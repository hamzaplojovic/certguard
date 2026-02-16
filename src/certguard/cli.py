"""Command-line interface for certguard."""

from pathlib import Path
from typing import Annotated, Optional

import typer
from rich.console import Console
from rich.table import Table

from certguard import __version__
from certguard.core import CertResult, check_certificates

app = typer.Typer(
    name="certguard",
    help="Check SSL certificate expiry from the command line.",
    add_completion=False,
    no_args_is_help=True,
)

console = Console()
err_console = Console(stderr=True)


def version_callback(value: bool) -> None:
    if value:
        console.print(f"certguard [bold]{__version__}[/bold]")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        Optional[bool],
        typer.Option(
            "--version",
            "-V",
            help="Show version and exit.",
            callback=version_callback,
            is_eager=True,
        ),
    ] = None,
) -> None:
    """Check SSL certificate expiry from the command line."""


def _status_label(result: CertResult, warn_days: int) -> str:
    """Return a Rich-formatted status label."""
    if result.error is not None:
        return "[red bold]ERROR[/red bold]"
    if result.cert_info is None:
        return "[red bold]ERROR[/red bold]"
    if result.cert_info.is_expired:
        return "[red bold]EXPIRED[/red bold]"
    if result.cert_info.days_remaining <= warn_days:
        return "[yellow]EXPIRING[/yellow]"
    return "[green]OK[/green]"


def _render_table(results: list[CertResult], warn_days: int) -> None:
    """Render certificate check results as a rich table."""
    table = Table(title="certguard", show_header=True, header_style="bold")
    table.add_column("Host", style="cyan", no_wrap=True)
    table.add_column("Port", justify="right")
    table.add_column("Status", justify="center")
    table.add_column("Expires", style="dim")
    table.add_column("Days Left", justify="right")
    table.add_column("Issuer", style="dim")

    for result in results:
        status = _status_label(result, warn_days)
        expires = (
            result.cert_info.not_after.strftime("%Y-%m-%d") if result.cert_info else "-"
        )
        days_left = str(result.cert_info.days_remaining) if result.cert_info else "-"
        issuer = result.cert_info.issuer if result.cert_info else result.error or "-"

        table.add_row(
            result.host,
            str(result.port),
            status,
            expires,
            days_left,
            issuer,
        )

    console.print()
    console.print(table)

    errors = [r for r in results if not r.ok]
    total = len(results)

    if errors:
        count = len(errors)
        plural = "s" if count != 1 else ""
        console.print(
            f"\n[red bold]{count}[/red bold] certificate{plural}"
            f" failed out of {total} checked",
        )
    else:
        console.print(f"\n[green]All {total} certificates valid.[/green]")


@app.command()
def check(
    hosts: Annotated[
        Optional[list[str]],
        typer.Argument(
            help="Hosts to check (e.g. example.com or example.com:8443).",
        ),
    ] = None,
    file: Annotated[
        Optional[Path],
        typer.Option(
            "--file",
            "-f",
            help="Read hosts from a file (one per line).",
        ),
    ] = None,
    output_json: Annotated[
        bool,
        typer.Option(
            "--json",
            "-j",
            help="Output results as JSON.",
        ),
    ] = False,
    warn_days: Annotated[
        int,
        typer.Option(
            "--warn-days",
            "-w",
            help="Warning threshold in days.",
        ),
    ] = 30,
    timeout: Annotated[
        float,
        typer.Option(
            "--timeout",
            "-t",
            help="Connection timeout in seconds.",
        ),
    ] = 10.0,
) -> None:
    """Check SSL certificate expiry for one or more hosts."""
    all_hosts: list[str] = list(hosts) if hosts else []

    if file is not None:
        if not file.exists():
            err_console.print(f"[red]File not found:[/red] {file}")
            raise typer.Exit(code=1)
        for line in file.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                all_hosts.append(line)

    if not all_hosts:
        err_console.print(
            "[red]No hosts specified.[/red] Pass hosts as arguments or use --file."
        )
        raise typer.Exit(code=1)

    results = check_certificates(all_hosts, timeout=timeout)

    if output_json:
        import json

        data = [r.to_dict() for r in results]
        console.print_json(json.dumps(data, indent=2))
    else:
        _render_table(results, warn_days)

    has_failures = any(not r.ok for r in results)
    has_expiring = any(
        r.cert_info is not None and r.cert_info.days_remaining <= warn_days
        for r in results
    )

    if has_failures or has_expiring:
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
