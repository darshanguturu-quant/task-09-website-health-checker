"""Unit and integration tests for CLI interface (src/main.py)."""

from click.testing import CliRunner
import pytest
from src.main import cli, render_report_cli
from src.models.probes import BrowserResult, DNSResult, HTTPResult, ProbeStatus, SSLResult
from src.models.report import HealthReport, InferredExplanations, LLMDiagnosis, ObservedEvidence, StatusTier, SubScores
from tests.mock_server import MockServer


@pytest.fixture(scope="module")
def cli_server():
    server = MockServer()
    server.start()
    yield server
    server.stop()


def test_cli_help():
    """Verify top-level CLI help command."""
    runner = CliRunner()
    result = runner.invoke(cli, ["--help"])
    assert result.exit_code == 0
    assert "Website Health Checker" in result.output
    assert "scan" in result.output
    assert "demo" in result.output


def test_cli_scan_help():
    """Verify scan command help output."""
    runner = CliRunner()
    result = runner.invoke(cli, ["scan", "--help"])
    assert result.exit_code == 0
    assert "--tier" in result.output
    assert "--allow-local-testing" in result.output


def test_cli_scan_json_output(cli_server, tmp_path):
    """Verify scan command with --json output and local testing override."""
    runner = CliRunner()
    target = f"{cli_server.base_url}/healthy"
    out_dir = str(tmp_path / "reports")

    result = runner.invoke(cli, [
        "scan",
        target,
        "--tier", "1",
        "--allow-local-testing",
        "--json",
        "--output-dir", out_dir,
    ])

    assert result.exit_code == 0
    assert "target_url" in result.output
    assert "reachability" in result.output


def test_render_report_cli_formatter():
    """Verify rich terminal formatting does not raise exceptions."""
    evidence = ObservedEvidence(
        target_url="https://example.com",
        resolved_ip="1.2.3.4",
        dns=DNSResult(domain="example.com", resolved_ips=["1.2.3.4"], status=ProbeStatus.PASS),
        ssl=SSLResult(hostname="example.com", is_valid=True, status=ProbeStatus.PASS),
        http=HTTPResult(url="https://example.com", final_url="https://example.com", status_code=200, status=ProbeStatus.PASS),
        browser=BrowserResult(executed=True, dom_hydrated=True, status=ProbeStatus.PASS),
    )
    sub = SubScores(reachability=100.0, security=100.0, performance=100.0, client_integrity=100.0)
    diag = LLMDiagnosis(
        root_cause="Test failure root cause",
        incident_category="CONFIG_DEFECT",
        severity="MEDIUM",
        impact_assessment="Minor glitch",
        remediation_steps=["Do step 1", "Do step 2"],
    )
    explanations = InferredExplanations(
        triage_triggered=True,
        triage_trigger_reason="Test trigger",
        reasoning_engine="claude-p",
        diagnosis=diag,
    )
    from src.reporting.metrics import CostAccountant
    cost = CostAccountant.compute_metrics(evidence, explanations)

    report = HealthReport(
        target_url="https://example.com",
        timestamp="2026-10-15T12:00:00Z",
        overall_score=95.0,
        status_tier=StatusTier.HEALTHY,
        sub_scores=sub,
        observed_evidence=evidence,
        inferred_explanations=explanations,
        cost_metrics=cost,
        total_execution_ms=120.0,
    )

    # Should execute and print without any UnicodeEncodeError or exceptions
    render_report_cli(report)
