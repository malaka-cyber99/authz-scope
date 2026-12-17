"""API wiring + safety tests. No live target needed.

A full scan needs a running VAmPI; these tests cover the parts that don't:
the health check, and that an out-of-scope target is refused before any request
is sent (the ScopeGuard fires inside run_scan).
"""

from fastapi.testclient import TestClient

from authz_scope.api import app

client = TestClient(app)


def test_health():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["tool"] == "AuthZ-Scope"


def test_dashboard_served():
    r = client.get("/")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    assert "AuthZ-Scope" in r.text and "Dashboard" in r.text


def test_scan_out_of_scope_is_refused():
    r = client.post("/scan", json={"target": "http://evil.example.com"})
    assert r.status_code == 200
    assert r.json()["error"] == "out_of_scope"
