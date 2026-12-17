"""Tests for the HTML report builder. No browser or network needed."""

from authz_scope.models import Finding, Replay, Verdict
from authz_scope.report import build_html_report, severity_label


def _findings():
    ev = Replay("other", "GET", "http://localhost:5000/books/v1/x", 200, "{}", {})
    confirmed = Finding("BOLA-read", "GET /books/v1/{book_title}", Verdict.CONFIRMED,
                        "Another user read the owner's object.", evidence=[ev])
    blocked = Finding("BFLA", "DELETE /users/v1/{username}", Verdict.BLOCKED,
                      "Server refused.", evidence=[Replay("other", "DELETE", "http://x", 401, "", None)])
    return [confirmed, blocked]


def test_severity_bands():
    assert severity_label(9.5) == "Critical"
    assert severity_label(8.1) == "High"
    assert severity_label(6.5) == "Medium"
    assert severity_label(2.0) == "Low"
    assert severity_label(0.0) == "None"


def test_report_is_self_contained_html():
    html = build_html_report("http://localhost:5000", _findings())
    assert html.startswith("<!DOCTYPE html>")
    assert "AuthZ-Scope" in html and "Executive summary" in html
    assert "<style>" in html  # CSS is inline, so the file opens standalone


def test_report_shows_verdicts_and_evidence():
    html = build_html_report("http://localhost:5000", _findings())
    assert "CONFIRMED" in html and "BLOCKED" in html
    assert "/books/v1/{book_title}" in html
    assert "AI suggests, the engine decides" in html  # methodology note


def test_report_escapes_hostile_body():
    ev = Replay("other", "GET", "http://x", 200, "<script>alert(1)</script>", None)
    f = Finding("BOLA-read", "GET /x", Verdict.CONFIRMED, "<img src=x onerror=1>", evidence=[ev])
    html = build_html_report("http://x", [f])
    assert "<script>alert(1)</script>" not in html   # raw tag must be escaped
    assert "&lt;img src=x onerror=1&gt;" in html
