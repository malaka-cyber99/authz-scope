"""Shared scan + triage logic, used by both the CLI and the REST API.

Keeping it here means the engine, the scope guard and the AI triage behave
identically however the scan is started.
"""

from __future__ import annotations

from .ai.client import OllamaClient
from .ai.triage import triage_finding
from .client import ScopedClient
from .config import load_scope
from .lab import vampi
from .models import Finding, Verdict
from .scope_guard import ScopeGuard


def run_scan(target: str) -> list[Finding]:
    """Run every access-control check against a target and return the findings.

    The ScopeGuard still enforces the allow-list, so the API can never be used
    to scan a host outside the configured scope.
    """
    guard = ScopeGuard(load_scope())
    client = ScopedClient(guard)
    try:
        return vampi.run_all_checks(client, target)
    finally:
        client.close()


def make_generate_fn(model: str):
    """Return (generate_fn, model_name) if Ollama is reachable, else (None, None)."""
    llm = OllamaClient(model=model)
    if llm.is_available():
        return (lambda prompt: llm.generate(prompt)), model
    return None, None


def triage_confirmed(findings: list[Finding], generate_fn=None) -> dict:
    """Triage every CONFIRMED finding; return {id(finding): TriageResult}."""
    return {
        id(f): triage_finding(f, generate_fn=generate_fn)
        for f in findings
        if f.verdict is Verdict.CONFIRMED
    }


def finding_to_dict(finding: Finding, triage=None) -> dict:
    """JSON-serializable view of a finding (+ its AI triage, when present)."""
    data = {
        "type": finding.test_type,
        "endpoint": finding.endpoint,
        "verdict": finding.verdict.value,
        "reason": finding.reason,
        "evidence": [
            {"identity": e.identity, "method": e.method, "url": e.url, "status": e.status}
            for e in finding.evidence
        ],
    }
    if triage is not None:
        data["triage"] = {
            "title": triage.title,
            "explanation": triage.explanation,
            "impact": triage.impact,
            "fix": triage.fix,
            "owasp": triage.owasp,
            "cwe": triage.cwe,
            "cvss_vector": triage.cvss_vector,
            "cvss_score": triage.cvss_score,
            "source": triage.source,
            "injection_flags": triage.injection_flags,
        }
    return data


def summarize(findings: list[Finding]) -> dict:
    """Counts by verdict, for an API response or a dashboard."""
    counts: dict = {}
    for f in findings:
        counts[f.verdict.value] = counts.get(f.verdict.value, 0) + 1
    return {"total": len(findings), "by_verdict": counts}
