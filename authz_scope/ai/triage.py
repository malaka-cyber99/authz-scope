"""AI triage: turn a confirmed finding into a human-readable write-up.

The LLM SUGGESTS the explanation, impact, CVSS vector and fix. Guardrails:
  - the output must pass a Pydantic schema (or we fall back to a template);
  - the CVSS score is computed by the `cvss` library, NEVER trusted from the LLM;
  - API-response evidence is wrapped as untrusted data before it enters the prompt.
The verdict itself is never produced here -- the engine already decided it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from pydantic import BaseModel, ValidationError

from ..models import Finding
from .sanitize import scan_for_injection, wrap_untrusted

# Map each test type to its OWASP/CWE labels and a default CVSS vector.
_DEFAULTS = {
    "BOLA-read": ("API1:2023", "CWE-639", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"),
    "BOLA-write": ("API1:2023", "CWE-639", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"),
    "BFLA": ("API5:2023", "CWE-285", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"),
}


class TriageSchema(BaseModel):
    """The shape the LLM output must match to be accepted."""
    title: str
    explanation: str
    impact: list[str]
    fix: str


@dataclass
class TriageResult:
    title: str
    explanation: str
    impact: list[str]
    cvss_vector: str
    cvss_score: float
    owasp: str
    cwe: str
    fix: str
    source: str          # "ai" or "fallback"
    injection_flags: list[str]  # injection phrases seen in the evidence


def _cvss_score(vector: str) -> float:
    """Compute the base score from a CVSS vector using the cvss library."""
    try:
        from cvss import CVSS3
        return float(CVSS3(vector).scores()[0])
    except Exception:
        return 0.0


def _prompt(finding: Finding) -> str:
    """Build the triage prompt, wrapping evidence bodies as untrusted data."""
    ev_lines = []
    for ev in finding.evidence:
        body = wrap_untrusted(ev.body_text, max_len=500)
        ev_lines.append(f"- {ev.identity} {ev.method} -> {ev.status}\n{body}")
    evidence = "\n".join(ev_lines)
    return (
        "You are a security triage assistant. A scanner has ALREADY confirmed a "
        "finding with evidence. Do NOT change the verdict. Write a short triage.\n\n"
        f"Finding type: {finding.test_type}\n"
        f"Endpoint: {finding.endpoint}\n"
        f"Engine reason: {finding.reason}\n\n"
        f"Evidence:\n{evidence}\n\n"
        'Reply with JSON only: {"title": str, "explanation": str, '
        '"impact": [str], "fix": str}. Keep it concise and factual.'
    )


def _fallback(finding: Finding, flags: list[str]) -> TriageResult:
    """Template write-up used when the LLM is unavailable or returns bad output."""
    owasp, cwe, vector = _DEFAULTS.get(finding.test_type, _DEFAULTS["BOLA-read"])
    titles = {
        "BOLA-read": "Broken Object Level Authorization (read)",
        "BOLA-write": "Broken Object Level Authorization (write)",
        "BFLA": "Broken Function Level Authorization",
    }
    return TriageResult(
        title=titles.get(finding.test_type, finding.test_type),
        explanation=finding.reason,
        impact=["An attacker can access or change data belonging to other users."],
        cvss_vector=vector,
        cvss_score=_cvss_score(vector),
        owasp=owasp,
        cwe=cwe,
        fix="Enforce an ownership check on the server for every object the caller references.",
        source="fallback",
        injection_flags=flags,
    )


def triage_finding(finding: Finding, generate_fn=None) -> TriageResult:
    """Produce a TriageResult. generate_fn(prompt) -> raw JSON string (the LLM).

    If generate_fn is None, raises, or returns invalid JSON, we use the template
    fallback. The CVSS score is always computed by the library.
    """
    # Flag any injection attempts hiding in the evidence (report, don't trust).
    flags: list[str] = []
    for ev in finding.evidence:
        flags.extend(scan_for_injection(ev.body_text))

    if generate_fn is None:
        return _fallback(finding, flags)

    try:
        raw = generate_fn(_prompt(finding))
        data = json.loads(raw)
        parsed = TriageSchema(**data)   # guardrail: must match the schema
    except (ValidationError, json.JSONDecodeError, Exception):
        return _fallback(finding, flags)

    owasp, cwe, vector = _DEFAULTS.get(finding.test_type, _DEFAULTS["BOLA-read"])
    return TriageResult(
        title=parsed.title,
        explanation=parsed.explanation,
        impact=parsed.impact,
        cvss_vector=vector,                 # vector is ours, not the LLM's
        cvss_score=_cvss_score(vector),     # score computed by the library
        owasp=owasp,
        cwe=cwe,
        fix=parsed.fix,
        source="ai",
        injection_flags=flags,
    )
