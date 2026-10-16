import asyncio
from pathlib import Path
import sys

# Ensure workspace root is in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from src.orchestrator import HealthCheckOrchestrator
from src.models.report import HealthReport, StatusTier

# Use ASCII fallback for Windows console compatibility
console = Console(highlight=False, legacy_windows=True if sys.platform == "win32" else None)


def render_report_cli(report: HealthReport) -> None:
    """Render executive summary in terminal using rich formatting."""
    tier_colors = {
        StatusTier.HEALTHY: "green",
        StatusTier.DEGRADED: "yellow",
        StatusTier.CRITICAL: "red",
    }
    color = tier_colors.get(report.status_tier, "white")

    console.print()
    header_text = (
        f"[bold {color}]Aggregate Health: {report.status_tier.value} ({report.overall_score:.1f}/100)[/bold {color}]\n"
        f"Target URL: {report.target_url} | Wall Time: {report.total_execution_ms:.1f}ms"
    )
    console.print(Panel(header_text, title="Website Health Report", border_style=color))

    # Sub-scores Table
    table = Table(title="Dimensional Health Breakdown", show_header=True, header_style="bold cyan")
    table.add_column("Dimension", style="bold")
    table.add_column("Score (0-100)", justify="right")
    table.add_column("Weight", justify="right")
    table.add_column("Status", justify="center")

    sub = report.sub_scores
    table.add_row("Reachability", f"{sub.reachability:.1f}", "35%", "[green]PASS[/green]" if sub.reachability >= 75 else "[red]FAIL[/red]")
    table.add_row("Security", f"{sub.security:.1f}", "25%", "[green]PASS[/green]" if sub.security >= 75 else "[yellow]WARN[/yellow]")
    table.add_row("Performance", f"{sub.performance:.1f}", "20%", "[green]PASS[/green]" if sub.performance >= 75 else "[yellow]DEGRADED[/yellow]")
    table.add_row("Client Integrity", f"{sub.client_integrity:.1f}", "20%", "[green]PASS[/green]" if sub.client_integrity >= 75 else "[yellow]DEGRADED[/yellow]")
    console.print(table)

    # Observed Evidence
    ev = report.observed_evidence
    evidence_table = Table(title="Deterministic Observed Evidence", show_header=True, header_style="bold blue")
    evidence_table.add_column("Component", style="bold")
    evidence_table.add_column("Observation Details")

    dns_status = f"Status: {ev.dns.status.value} | IPs: {', '.join(ev.dns.ip_addresses) if ev.dns.ip_addresses else 'None'} ({ev.dns.query_time_ms:.1f}ms)"
    ssl_status = f"Status: {ev.ssl.status.value} | Valid: {ev.ssl.is_valid} | Remaining: {ev.ssl.days_until_expiration or 0}d | TLS: {ev.ssl.tls_version or 'N/A'}"
    http_status = f"Status: {ev.http.status_code or 'N/A'} | TTFB: {ev.http.ttfb_ms:.1f}ms | Latency: {ev.http.total_latency_ms:.1f}ms | SPA: {ev.http.is_spa}"
    browser_status = f"Executed: {ev.browser.executed} | Hydrated: {ev.browser.dom_hydrated} | JS Errors: {len(ev.browser.console_errors)} | Exceptions: {len(ev.browser.uncaught_exceptions)}"

    evidence_table.add_row("DNS Resolution", dns_status)
    evidence_table.add_row("SSL/TLS Certificate", ssl_status)
    evidence_table.add_row("HTTP Endpoint", http_status)
    evidence_table.add_row("Headless Browser", browser_status)
    console.print(evidence_table)

    # Cognitive Diagnosis
    diag = report.inferred_explanations.diagnosis
    if report.inferred_explanations.triage_triggered and diag:
        diag_text = (
            f"[bold red]Root Cause:[/bold red] {diag.root_cause}\n"
            f"[bold]Category:[/bold] {diag.incident_category} | [bold]Severity:[/bold] {diag.severity}\n"
            f"[bold]Impact:[/bold] {diag.impact_assessment}\n\n"
            f"[bold cyan]Prescribed Remediation Steps:[/bold cyan]\n"
        )
        for i, step in enumerate(diag.remediation_steps, 1):
            diag_text += f"  {i}. {step}\n"
        console.print(Panel(diag_text.strip(), title="Cognitive Diagnosis (Tier 3 AI SRE)", border_style="red"))

    # Cost Footprint
    c = report.cost_metrics
    console.print(
        f"[dim]Resource Audit: Sockets: {c.tier1_requests_count} | Browser: {c.tier2_browser_launched} | "
        f"LLM Tokens: {c.prompt_tokens} in / {c.completion_tokens} out | Total Scan Cost: ${c.estimated_cost_usd:.6f}[/dim]\n"
    )


@click.group(invoke_without_command=True)
@click.option("--url", default=None, help="Target URL to scan when invoked without subcommand.")
@click.option("--output-dir", "-o", default="./reports", help="Directory where reports are written.")
@click.option("--tier", "-t", default=3, type=int, help="Maximum evaluation tier to execute (1, 2, or 3).")
@click.option("--json", "json_output", is_flag=True, help="Output raw JSON to stdout.")
@click.option("--allow-local-testing", is_flag=True, help="Permit scanning localhost/127.0.0.1 for local testing.")
@click.pass_context
def cli(ctx, url: str | None, output_dir: str, tier: int, json_output: bool, allow_local_testing: bool):
    """Website Health Checker - Multi-tier Autonomous Monitoring Agent."""
    if ctx.invoked_subcommand is None:
        if url:
            ctx.invoke(
                scan,
                url=url,
                tier=tier,
                output_dir=output_dir,
                json_output=json_output,
                allow_local_testing=allow_local_testing,
                force_browser=False,
                force_llm=False,
            )
        else:
            click.echo(ctx.get_help())


@cli.command()
@click.argument("url")
@click.option("--tier", "-t", default=3, type=int, help="Maximum evaluation tier to execute (1, 2, or 3).")
@click.option("--output-dir", "-o", default="./reports", help="Directory where JSON and Markdown reports will be written.")
@click.option("--json", "json_output", is_flag=True, help="Output raw JSON to stdout.")
@click.option("--allow-local-testing", is_flag=True, help="Permit scanning localhost/127.0.0.1 for local testing.")
@click.option("--force-browser", is_flag=True, help="Force browser inspection regardless of heuristics.")
@click.option("--force-llm", is_flag=True, help="Force cognitive LLM reasoning regardless of status.")
def scan(url: str, tier: int, output_dir: str, json_output: bool, allow_local_testing: bool, force_browser: bool, force_llm: bool):
    """Scan a target website and evaluate its multi-tier health."""
    orchestrator = HealthCheckOrchestrator(allow_local=allow_local_testing)

    try:
        report = asyncio.run(orchestrator.run(
            url=url,
            max_tier=tier,
            force_browser=force_browser,
            force_llm=force_llm,
            output_dir=output_dir,
        ))

        if json_output:
            click.echo(report.model_dump_json(indent=2))
        else:
            render_report_cli(report)
            console.print(f"[bold green][OK][/bold green] Reports saved to: {Path(output_dir).resolve()}")

        # Exit code reflects health
        if report.status_tier == StatusTier.CRITICAL:
            sys.exit(1)
        elif report.status_tier == StatusTier.DEGRADED:
            sys.exit(0)
        else:
            sys.exit(0)

    except Exception as e:
        console.print(f"[bold red][ERROR][/bold red] Scan failed: {e}")
        sys.exit(2)


@cli.command()
@click.option("--output-dir", "-o", default="./reports", help="Output directory for reports.")
def demo(output_dir: str):
    """Run non-interactive demonstration showcasing all 3 tiers with mock server."""
    from tests.mock_server import MockServer

    async def _run_demo():
        console.print(Panel("[bold cyan]Website Health Checker — Live Demonstration[/bold cyan]\nRunning tiered health checks against healthy and anomalous endpoints."))

        # Start offline mock server
        server = MockServer()
        server.start()
        port = server.port

        orchestrator = HealthCheckOrchestrator(allow_local=True)

        try:
            # 1. Healthy Endpoint
            console.print("[bold yellow]Demo 1: Probing Healthy Fast-Path Endpoint (Tier 1 Fast-Path)[/bold yellow]")
            r1 = await orchestrator.run(
                url=f"http://127.0.0.1:{port}/healthy",
                max_tier=3,
                output_dir=f"{output_dir}/demo_healthy",
            )
            render_report_cli(r1)

            # 2. SPA Hydration Crash Endpoint
            console.print("[bold yellow]Demo 2: Probing SPA Hydration & Script Failure (Tier 2 & 3 Escalation)[/bold yellow]")
            r2 = await orchestrator.run(
                url=f"http://127.0.0.1:{port}/spa",
                max_tier=3,
                force_browser=True,
                output_dir=f"{output_dir}/demo_spa",
            )
            render_report_cli(r2)

            # 3. HTTP 500 Server Crash Endpoint
            console.print("[bold yellow]Demo 3: Probing HTTP 500 Server Crash (Tier 3 Cognitive SRE Diagnosis)[/bold yellow]")
            r3 = await orchestrator.run(
                url=f"http://127.0.0.1:{port}/error-500",
                max_tier=3,
                output_dir=f"{output_dir}/demo_500",
            )
            render_report_cli(r3)

            console.print("[bold green][OK] All demonstration scenarios executed successfully![/bold green]")
        finally:
            server.stop()

    asyncio.run(_run_demo())


if __name__ == "__main__":
    cli()
