"""Turn scan findings into a self-contained HTML report (print -> PDF).

Pure presentation: the engine's verdicts and the AI triage are passed in; this
module only lays them out. All user/evidence text is HTML-escaped, so the report
itself can never be broken (or injected) by a hostile response body.
"""

from __future__ import annotations

import html
from datetime import datetime, timezone

from .models import Finding, Verdict

# CVSS v3 severity bands (score -> label).
_BANDS = [(9.0, "Critical"), (7.0, "High"), (4.0, "Medium"), (0.1, "Low")]

_VERDICT_CLASS = {
    Verdict.CONFIRMED: "v-confirmed",
    Verdict.NEEDS_REVIEW: "v-review",
    Verdict.BLOCKED: "v-blocked",
    Verdict.NOT_A_FINDING: "v-clear",
    Verdict.SKIP: "v-skip",
}


def severity_label(score: float) -> str:
    """Map a CVSS base score to its severity band."""
    for cutoff, label in _BANDS:
        if score >= cutoff:
            return label
    return "None"


def _esc(text: object) -> str:
    return html.escape(str(text))


def _evidence_rows(finding: Finding) -> str:
    rows = []
    for ev in finding.evidence:
        rows.append(
            "<tr><td>{ident}</td><td>{method}</td><td class='mono'>{url}</td>"
            "<td class='status s{status}'>{status}</td></tr>".format(
                ident=_esc(ev.identity),
                method=_esc(ev.method),
                url=_esc(ev.url),
                status=_esc(ev.status),
            )
        )
    return "".join(rows)


def _finding_card(finding: Finding, triage) -> str:
    """Detailed card for one confirmed finding."""
    if triage is not None:
        sev = severity_label(triage.cvss_score)
        title = _esc(triage.title)
        meta = "{owasp} &middot; {cwe} &middot; CVSS {score} ({sev})".format(
            owasp=_esc(triage.owasp), cwe=_esc(triage.cwe),
            score=_esc(triage.cvss_score), sev=_esc(sev),
        )
        explanation = _esc(triage.explanation)
        impact = "".join(f"<li>{_esc(i)}</li>" for i in triage.impact)
        fix = _esc(triage.fix)
        source = _esc(triage.source)
        inj = ""
        if triage.injection_flags:
            flags = _esc(", ".join(triage.injection_flags))
            inj = (f"<p class='inj'>&#9888; Prompt-injection attempt in the "
                   f"response body: {flags}. The LLM was never allowed to set "
                   f"the verdict.</p>")
    else:
        sev = "High"
        title = _esc(finding.test_type)
        meta = "no AI triage (run with --explain for a full write-up)"
        explanation = _esc(finding.reason)
        impact = "<li>An attacker can access or change data belonging to other users.</li>"
        fix = "Enforce an ownership/role check on the server for every request."
        source = "engine"
        inj = ""

    return """
    <section class="finding sev-{sevclass}">
      <div class="finding-head">
        <span class="sev-badge sev-{sevclass}">{sev}</span>
        <h3>{title}</h3>
      </div>
      <p class="meta">{endpoint} &nbsp;|&nbsp; {meta} &nbsp;|&nbsp; <span class="src">{source}</span></p>
      <p>{explanation}</p>
      {inj}
      <h4>Impact</h4>
      <ul>{impact}</ul>
      <h4>Evidence (every verdict is backed by a replayed request)</h4>
      <table class="ev">
        <thead><tr><th>Identity</th><th>Method</th><th>URL</th><th>Status</th></tr></thead>
        <tbody>{evrows}</tbody>
      </table>
      <h4>Fix</h4>
      <p>{fix}</p>
    </section>
    """.format(
        sevclass=sev.lower(), sev=_esc(sev), title=title, endpoint=_esc(finding.endpoint),
        meta=meta, source=source, explanation=explanation, inj=inj,
        impact=impact, evrows=_evidence_rows(finding), fix=fix,
    )


def build_html_report(target: str, findings: list[Finding], triages: dict | None = None) -> str:
    """Return a complete, self-contained HTML report for one scan."""
    triages = triages or {}
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    confirmed = [f for f in findings if f.verdict is Verdict.CONFIRMED]
    blocked = [f for f in findings if f.verdict is Verdict.BLOCKED]
    clear = [f for f in findings if f.verdict is Verdict.NOT_A_FINDING]

    # Severity tally over confirmed findings.
    tally = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "None": 0}
    for f in confirmed:
        t = triages.get(id(f))
        tally[severity_label(t.cvss_score) if t else "High"] += 1

    cards = "".join(_finding_card(f, triages.get(id(f))) for f in confirmed) or \
        "<p class='good'>No access-control findings were confirmed on this target.</p>"

    all_rows = "".join(
        "<tr><td>{t}</td><td class='mono'>{e}</td>"
        "<td><span class='pill {cls}'>{v}</span></td><td>{r}</td></tr>".format(
            t=_esc(f.test_type), e=_esc(f.endpoint),
            cls=_VERDICT_CLASS.get(f.verdict, ""), v=_esc(f.verdict.value),
            r=_esc(f.reason),
        )
        for f in findings
    )

    sev_cards = "".join(
        f"<div class='stat sev-{k.lower()}'><div class='n'>{v}</div><div class='l'>{k}</div></div>"
        for k, v in tally.items() if v
    ) or "<div class='stat sev-none'><div class='n'>0</div><div class='l'>Findings</div></div>"

    return _TEMPLATE.format(
        target=_esc(target), generated=_esc(generated),
        total=len(findings), confirmed=len(confirmed),
        blocked=len(blocked), clear=len(clear),
        sev_cards=sev_cards, cards=cards, all_rows=all_rows,
    )


_TEMPLATE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AuthZ-Scope report &mdash; {target}</title>
<style>
  :root {{ --ink:#1a1a2e; --muted:#5a5a72; --line:#e3e3ee; --bg:#f7f7fb;
           --crit:#b00020; --high:#d64545; --med:#c98a00; --low:#3a86c8; --good:#2e9e5b; }}
  * {{ box-sizing:border-box; }}
  body {{ font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;
          color:var(--ink); margin:0; background:var(--bg); line-height:1.5; }}
  .wrap {{ max-width:860px; margin:0 auto; padding:40px 28px 80px; background:#fff; }}
  header {{ border-bottom:3px solid var(--ink); padding-bottom:16px; margin-bottom:24px; }}
  h1 {{ margin:0 0 4px; font-size:26px; }}
  h1 .ai {{ color:var(--high); }}
  .sub {{ color:var(--muted); font-size:14px; }}
  .sub b {{ color:var(--ink); }}
  h2 {{ font-size:18px; margin:32px 0 12px; border-bottom:1px solid var(--line); padding-bottom:6px; }}
  h3 {{ margin:0; font-size:17px; }}
  h4 {{ margin:16px 0 6px; font-size:13px; text-transform:uppercase; letter-spacing:.04em; color:var(--muted); }}
  .stats {{ display:flex; gap:12px; flex-wrap:wrap; margin:18px 0; }}
  .stat {{ flex:1; min-width:110px; border:1px solid var(--line); border-radius:10px; padding:14px; text-align:center; }}
  .stat .n {{ font-size:28px; font-weight:700; }}
  .stat .l {{ font-size:12px; color:var(--muted); text-transform:uppercase; letter-spacing:.04em; }}
  .sev-critical .n {{ color:var(--crit); }} .sev-high .n {{ color:var(--high); }}
  .sev-medium .n {{ color:var(--med); }} .sev-low .n {{ color:var(--low); }}
  .finding {{ border:1px solid var(--line); border-left:5px solid var(--muted); border-radius:10px;
              padding:18px 20px; margin:16px 0; }}
  .finding.sev-critical {{ border-left-color:var(--crit); }}
  .finding.sev-high {{ border-left-color:var(--high); }}
  .finding.sev-medium {{ border-left-color:var(--med); }}
  .finding.sev-low {{ border-left-color:var(--low); }}
  .finding-head {{ display:flex; align-items:center; gap:10px; }}
  .sev-badge {{ font-size:11px; font-weight:700; color:#fff; padding:3px 8px; border-radius:20px; }}
  .sev-badge.sev-critical {{ background:var(--crit); }} .sev-badge.sev-high {{ background:var(--high); }}
  .sev-badge.sev-medium {{ background:var(--med); }} .sev-badge.sev-low {{ background:var(--low); }}
  .meta {{ font-size:13px; color:var(--muted); margin:8px 0 4px; }}
  .src {{ font-variant:small-caps; }}
  .inj {{ background:#fff4f4; border:1px solid #f3c2c2; color:var(--crit); padding:8px 10px; border-radius:8px; font-size:13px; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; margin:6px 0; }}
  th, td {{ text-align:left; padding:7px 9px; border-bottom:1px solid var(--line); }}
  th {{ color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.04em; }}
  .mono {{ font-family:ui-monospace,Menlo,Consolas,monospace; font-size:12px; }}
  .status {{ font-weight:700; }}
  .pill {{ font-size:11px; font-weight:700; padding:2px 8px; border-radius:20px; display:inline-block; }}
  .v-confirmed {{ background:#fde8e8; color:var(--crit); }}
  .v-blocked {{ background:#e6f6ec; color:var(--good); }}
  .v-clear {{ background:#eef0f4; color:var(--muted); }}
  .v-review {{ background:#fff6e0; color:var(--med); }}
  .good {{ color:var(--good); font-weight:600; }}
  footer {{ margin-top:36px; padding-top:16px; border-top:1px solid var(--line); font-size:12px; color:var(--muted); }}
  @media print {{ body {{ background:#fff; }} .wrap {{ max-width:none; }} }}
</style></head>
<body><div class="wrap">
  <header>
    <h1>AuthZ-Scope <span class="ai">AI-Powered</span> Report</h1>
    <p class="sub">Target: <b>{target}</b> &nbsp;&middot;&nbsp; Generated: <b>{generated}</b>
       &nbsp;&middot;&nbsp; Access-control scan (BOLA / BFLA)</p>
  </header>

  <h2>Executive summary</h2>
  <div class="stats">
    <div class="stat"><div class="n">{total}</div><div class="l">Checks run</div></div>
    <div class="stat sev-high"><div class="n">{confirmed}</div><div class="l">Confirmed</div></div>
    <div class="stat"><div class="n">{blocked}</div><div class="l">Blocked (secure)</div></div>
    <div class="stat"><div class="n">{clear}</div><div class="l">Not a finding</div></div>
  </div>
  <div class="stats">{sev_cards}</div>

  <h2>Confirmed findings</h2>
  {cards}

  <h2>All checks</h2>
  <table>
    <thead><tr><th>Type</th><th>Endpoint</th><th>Verdict</th><th>Reason</th></tr></thead>
    <tbody>{all_rows}</tbody>
  </table>

  <footer>
    <p><b>Method &mdash; AI suggests, the engine decides.</b> Every verdict above is
    produced by a deterministic engine that replays each request as different users
    (owner, another user, admin, anonymous) and compares the results. The local LLM
    only drafts the explanation, impact and fix; CVSS scores are computed by a library.</p>
    <p><b>Authorized testing only.</b> This tool is restricted to an allow-listed scope
    and was run against a local lab target. Scanning systems without permission is illegal.</p>
    <p>Generated by AuthZ-Scope &mdash; github.com/malaka-cyber99/authz-scope</p>
  </footer>
</div></body></html>
"""
