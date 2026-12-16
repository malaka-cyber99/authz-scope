"""Command-line interface. Run a scan against the VAmPI lab and print the results.

Usage:
    authz-scope scan --target http://localhost:5000     # vulnerable
    authz-scope scan --target http://localhost:5001     # secure (should find nothing)
"""

from __future__ import annotations

import typer
from rich.console import Console
from rich.table import Table

from rich.panel import Panel

from .ai.client import OllamaClient
from .ai.triage import triage_finding
from .client import ScopedClient
from .config import load_scope
from .lab import vampi
from .models import Verdict
from .scope_guard import ScopeGuard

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
    model: str = typer.Option("qwen2.5-coder:7b", help="Ollama model for --explain."),
):
    """Run all access-control checks against a VAmPI target and print a results table."""
    scope = load_scope()
    guard = ScopeGuard(scope)
    client = ScopedClient(guard)

    console.print(f"[bold]AuthZ-Scope[/bold] scanning [cyan]{target}[/cyan]")
    console.print("  setting up the lab and running checks ...")

    try:
        findings = vampi.run_all_checks(client, target)
    except Exception as exc:  # noqa: BLE001 -- show the user a clean message
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1)
    finally:
        client.close()

    # Build a results table.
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
        table.add_row(
            f.test_type,
            f.endpoint,
            f"[{style}]{f.verdict.value}[/{style}]",
            evidence,
        )

    console.print(table)
    console.print(
        f"\n[bold]{confirmed}[/bold] confirmed finding(s) out of {len(findings)} checks. "
        "Every verdict is backed by the evidence above."
    )

    if explain:
        _explain_findings([f for f in findings if f.verdict is Verdict.CONFIRMED], model)


def _explain_findings(confirmed_findings, model: str) -> None:
    """Run AI triage on confirmed findings and print a write-up for each."""
    if not confirmed_findings:
        return

    # Use the local LLM if it is up; otherwise fall back to templates.
    llm = OllamaClient(model=model)
    generate_fn = None
    if llm.is_available():
        generate_fn = lambda prompt: llm.generate(prompt)  # noqa: E731
        console.print(f"\n[bold]AI triage[/bold] using [cyan]{model}[/cyan] ...")
    else:
        console.print("\n[yellow]Ollama not reachable — using template fallback for triage.[/yellow]")

    for f in confirmed_findings:
        t = triage_finding(f, generate_fn=generate_fn)
        lines = [
            f"[bold]{t.title}[/bold]  ([dim]{t.source}[/dim])",
            f"OWASP {t.owasp} · {t.cwe} · CVSS {t.cvss_score} ({t.cvss_vector})",
            "",
            t.explanation,
            "",
            "Impact:",
        ]
        lines += [f"  - {i}" for i in t.impact]
        lines += ["", f"Fix: {t.fix}"]
        if t.injection_flags:
            lines += ["", f"[bold red]⚠ Prompt-injection attempt in the response:[/bold red] {t.injection_flags}"]
        console.print(Panel("\n".join(lines), title=f"{f.test_type}  {f.endpoint}", expand=False))


if __name__ == "__main__":
    app()
