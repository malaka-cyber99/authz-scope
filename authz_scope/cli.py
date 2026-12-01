"""Command-line interface. Run a scan against the VAmPI lab and print the result.

Usage:
    authz-scope scan --target http://localhost:5000     # vulnerable
    authz-scope scan --target http://localhost:5001     # secure (should find nothing)
"""

from __future__ import annotations

import typer
from rich.console import Console
from rich.panel import Panel

from .client import ScopedClient
from .config import load_scope
from .detector import check_bola_read
from .lab import vampi
from .models import Verdict
from .scope_guard import ScopeGuard

app = typer.Typer(add_completion=False, help="AuthZ-Scope: API access-control scanner.")
console = Console()


@app.callback()
def main() -> None:
    """AuthZ-Scope: an AI-assisted API access-control scanner."""
    # This empty callback makes 'scan' a real subcommand (authz-scope scan ...).

VERDICT_COLOR = {
    Verdict.CONFIRMED: "bold red",
    Verdict.NEEDS_REVIEW: "yellow",
    Verdict.BLOCKED: "green",
    Verdict.NOT_A_FINDING: "dim",
    Verdict.SKIP: "dim",
}


@app.command()
def scan(target: str = typer.Option("http://localhost:5000", help="Base URL of the VAmPI target.")):
    """Run the BOLA-read test against a VAmPI target."""
    scope = load_scope()
    guard = ScopeGuard(scope)
    client = ScopedClient(guard)

    console.print(f"[bold]AuthZ-Scope[/bold] scanning [cyan]{target}[/cyan]")

    try:
        # 1. Set up the lab (register, log in, create a book owned by User A).
        console.print("  setting up the lab (users + a book) ...")
        lab = vampi.seed(client, target)

        book_url = f"{target}/books/v1/{lab.book_title}"
        endpoint = "GET /books/v1/{book_title}"

        # 2. Replay the SAME request as three identities.
        console.print("  replaying the request as owner, other user, no token ...")
        baseline = client.request("GET", book_url, "owner", token=lab.token_a)
        attack = client.request("GET", book_url, "other", token=lab.token_b)
        anon = client.request("GET", book_url, "anonymous", token=None)

        # 3. Let the engine decide.
        finding = check_bola_read(baseline, attack, anon, lab.owner_markers, endpoint)
    except Exception as exc:  # noqa: BLE001 -- show the user a clean message
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1)
    finally:
        client.close()

    # 4. Print the result.
    color = VERDICT_COLOR.get(finding.verdict, "white")
    lines = [
        f"Endpoint : {finding.endpoint}",
        f"Verdict  : [{color}]{finding.verdict.value}[/{color}]",
        f"Reason   : {finding.reason}",
        "",
        "Evidence (status code per identity):",
    ]
    for ev in finding.evidence:
        lines.append(f"  {ev.identity:<10} {ev.method} -> {ev.status}")
    console.print(Panel("\n".join(lines), title="BOLA-read result", expand=False))


if __name__ == "__main__":
    app()
