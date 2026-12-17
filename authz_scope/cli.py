"""Command-line interface. Run a scan against the VAmPI lab and print the results.

Usage:
    authz-scope scan --target http://localhost:5000              # vulnerable
    authz-scope scan --target http://localhost:5001              # secure (finds nothing)
    authz-scope scan --target http://localhost:5000 --explain    # + AI write-ups
    authz-scope scan --target http://localhost:5000 --report out.html
"""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from .models import Verdict
from .report import build_html_report
from .service import make_generate_fn, run_scan, triage_confirmed

app = typer.Typer(add_completion=False, help="AuthZ-Scope: API access-control scanner.")
console = Console()


@app.callback()
def main() -> None:
    """AuthZ-Scope: an AI-assisted API access-control scanner."""
    # This empty callback makes 'scan' a real subcommand (authz-scope scan ...).


VERDICT_STYLE = {
    Verdict.CONFIRMED: "bold red",
    Verdict.NEEDS_REVIEW: "yellow",
    Verdict.BLOCKED: "green",
    Verdict.NOT_A_FINDING: "dim",
    Verdict.SKIP: "dim",
}


@app.command()
def scan(
    target: str = typer.Option("http://localhost:5000", help="Base URL of the VAmPI target."),
    explain: bool = typer.Option(False, "--explain", help="Use the local LLM to explain confirmed findings."),
    report: str = typer.Option(None, "--report", help="Write an HTML report to this path."),
    model: str = typer.Option("qwen2.5-coder:7b", help="Ollama model for --explain / --report."),
):
    """Run all access-control checks against a VAmPI target and print a results table."""
    console.print(f"[bold]AuthZ-Scope[/bold] scanning [cyan]{target}[/cyan]")
    console.print("  setting up the lab and running checks ...")

    try:
        findings = run_scan(target)
    except Exception as exc:  # noqa: BLE001 -- show the user a clean message
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1)

    # Results table.
    table = Table(title=f"AuthZ-Scope results for {target}")
    table.add_column("Type", style="cyan", no_wrap=True)
    table.add_column("Endpoint")
    table.add_column("Verdict")
    table.add_column("Evidence (identity -> status)")

    confirmed = 0
    for f in findings:
        if f.verdict is Verdict.CONFIRMED:
            confirmed += 1
        style = VERDICT_STYLE.get(f.verdict, "white")
        evidence = "  ".join(f"{ev.identity}->{ev.status}" for ev in f.evidence)
        table.add_row(f.test_type, f.endpoint, f"[{style}]{f.verdict.value}[/{style}]", evidence)

    console.print(table)
    console.print(
        f"\n[bold]{confirmed}[/bold] confirmed finding(s) out of {len(findings)} checks. "
        "Every verdict is backed by the evidence above."
    )

    # AI triage runs once if either --explain or --report needs it.
    triages: dict = {}
    if explain or report:
        triages = _triage(findings, model, show_panels=explain)

    if report:
        out = Path(report)
        out.write_text(build_html_report(target, findings, triages), encoding="utf-8")
        console.print(f"\n[green]Report written:[/green] {out.resolve()}")
        console.print("  Open it in a browser and use Print \u2192 Save as PDF for a PDF copy.")


def _triage(findings, model: str, show_panels: bool) -> dict:
    """Triage confirmed findings (LLM if reachable, else fallback); optionally print."""
    confirmed = [f for f in findings if f.verdict is Verdict.CONFIRMED]
    if not confirmed:
        return {}

    generate_fn, used = make_generate_fn(model)
    if used:
        console.print(f"\n[bold]AI triage[/bold] using [cyan]{used}[/cyan] ...")
    else:
        console.print("\n[yellow]Ollama not reachable — using template fallback for triage.[/yellow]")

    results = triage_confirmed(findings, generate_fn)

    if show_panels:
        for f in confirmed:
            t = results[id(f)]
            lines = [
                f"[bold]{t.title}[/bold]  ([dim]{t.source}[/dim])",
                f"OWASP {t.owasp} · {t.cwe} · CVSS {t.cvss_score} ({t.cvss_vector})",
                "", t.explanation, "", "Impact:",
            ]
            lines += [f"  - {i}" for i in t.impact]
            lines += ["", f"Fix: {t.fix}"]
            if t.injection_flags:
                lines += ["", f"[bold red]⚠ Prompt-injection attempt:[/bold red] {t.injection_flags}"]
            console.print(Panel("\n".join(lines), title=f"{f.test_type}  {f.endpoint}", expand=False))

    return results


if __name__ == "__main__":
    app()
