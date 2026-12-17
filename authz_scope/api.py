"""REST API for AuthZ-Scope (FastAPI).

Run it with:
    uvicorn authz_scope.api:app --reload
Then open http://127.0.0.1:8000/docs for the interactive API docs.

Endpoints:
    GET  /health          -> liveness check
    POST /scan            -> run a scan, return findings as JSON
    POST /report          -> run a scan, return the HTML report

The scan still goes through the ScopeGuard, so a request can only target an
allow-listed host (default: localhost). Scanning anything else is refused.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from .report import build_html_report
from .scope_guard import ScopeError
from .service import finding_to_dict, make_generate_fn, run_scan, summarize, triage_confirmed

app = FastAPI(
    title="AuthZ-Scope API",
    version="0.4",
    description="AI-assisted API access-control scanner (BOLA / BFLA). AI suggests, the engine decides.",
)

_DASHBOARD = Path(__file__).parent / "static" / "dashboard.html"


@app.get("/", response_class=HTMLResponse)
def dashboard() -> str:
    """Serve the web dashboard. It calls POST /scan on this same server."""
    return _DASHBOARD.read_text(encoding="utf-8")


class ScanRequest(BaseModel):
    target: str = "http://localhost:5000"
    explain: bool = False
    model: str = "qwen2.5-coder:7b"


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "tool": "AuthZ-Scope", "version": app.version}


def _scan_and_triage(req: ScanRequest):
    findings = run_scan(req.target)
    triages = {}
    if req.explain:
        generate_fn, _ = make_generate_fn(req.model)
        triages = triage_confirmed(findings, generate_fn)
    return findings, triages


@app.post("/scan")
def scan(req: ScanRequest) -> dict:
    """Run all access-control checks and return the findings as JSON."""
    try:
        findings, triages = _scan_and_triage(req)
    except ScopeError as exc:
        return {"error": "out_of_scope", "detail": str(exc)}
    return {
        "target": req.target,
        "summary": summarize(findings),
        "findings": [finding_to_dict(f, triages.get(id(f))) for f in findings],
    }


@app.post("/report", response_class=HTMLResponse)
def report(req: ScanRequest) -> str:
    """Run a scan and return the full HTML report."""
    try:
        findings, triages = _scan_and_triage(req)
    except ScopeError as exc:
        return f"<h1>Out of scope</h1><p>{exc}</p>"
    return build_html_report(req.target, findings, triages)
