"""Unit tests for Tier 4 Scoring, Cost Accounting, and Report Exporting."""

from pathlib import Path
import json
import pytest

from src.models.probes import BrowserResult, ConsoleMessage, DNSResult, HTTPResult, ProbeStatus, SSLResult
from src.models.report import HealthReport, InferredExplanations, ObservedEvidence, StatusTier
from src.reporting.exporter import ReportExporter
from src.reporting.metrics import CostAccountant
from src.reporting.scoring import HealthScorer


@pytest.fixture
def sample_evidence():
    """Create realistic sample evidence for scoring."""
    return ObservedEvidence(
        target_url="https://example.com",
        resolved_ip="93.184.216.34",
        dns=DNSResult(domain="example.com", resolved_ips=["93.184.216.34"], latency_ms=15.0, status=ProbeStatus.PASS),
        ssl=SSLResult(
            hostname="example.com",
            is_valid=True,
            days_until_expiration=60,
            tls_version="TLSv1.3",
            issuer="Let's Encrypt",
            valid_to="2026-12-01T00:00:00Z",
            status=ProbeStatus.PASS,
        ),
        http=HTTPResult(
            url="https://example.com",
            final_url="https://example.com",
            status_code=200,
            ttfb_ms=150.0,
            total_latency_ms=180.0,
            missing_security_headers=[],
            status=ProbeStatus.PASS,
        ),
        browser=BrowserResult(
            executed=False,
            dom_hydrated=True,
            status=ProbeStatus.PASS,
        ),
    )


class TestHealthScorer:
    """Test multi-dimensional scoring equations."""

    def test_reachability_full_score(self, sample_evidence):
        score = HealthScorer.calculate_reachability(sample_evidence)
        assert score == 100.0

    def test_reachability_dns_fail(self, sample_evidence):
        sample_evidence.dns.status = ProbeStatus.FAIL
        score = HealthScorer.calculate_reachability(sample_evidence)
        assert score == 0.0

    def test_reachability_http_fail(self, sample_evidence):
        sample_evidence.http.status = ProbeStatus.FAIL
        score = HealthScorer.calculate_reachability(sample_evidence)
        assert score == 0.0

    def test_security_full_score(self, sample_evidence):
        score = HealthScorer.calculate_security(sample_evidence)
        assert score == 100.0

    def test_security_http_plain_penalty(self, sample_evidence):
        sample_evidence.target_url = "http://example.com"
        score = HealthScorer.calculate_security(sample_evidence)
        assert score == 25.0

    def test_performance_ttfb_curves(self, sample_evidence):
        sample_evidence.http.ttfb_ms = 100.0
        assert HealthScorer.calculate_performance(sample_evidence) == 100.0

        sample_evidence.http.ttfb_ms = 400.0
        score_400 = HealthScorer.calculate_performance(sample_evidence)
        assert 75.0 < score_400 < 90.0

        sample_evidence.http.ttfb_ms = 3500.0
        score_slow = HealthScorer.calculate_performance(sample_evidence)
        assert score_slow < 30.0

    def test_client_integrity_penalties(self, sample_evidence):
        sample_evidence.browser.executed = True
        sample_evidence.browser.dom_hydrated = False
        sample_evidence.browser.console_errors = [ConsoleMessage(level="error", text="TypeError")]
        score = HealthScorer.calculate_client_integrity(sample_evidence)
        assert score <= 50.0

    def test_composite_classification(self, sample_evidence):
        overall, status, sub_scores = HealthScorer.compute_all_scores(sample_evidence)
        assert overall >= 90.0
        assert status == StatusTier.HEALTHY
        assert sub_scores.reachability == 100.0


class TestCostAccountant:
    """Test cost and resource consumption calculations."""

    def test_fast_path_cost(self, sample_evidence):
        cost = CostAccountant.compute_metrics(sample_evidence)
        assert cost.tier1_requests_count >= 2
        assert cost.tier2_browser_launched is False
        assert cost.tier3_llm_invoked is False
        assert cost.estimated_cost_usd < 0.0001

    def test_browser_and_llm_cost(self, sample_evidence):
        sample_evidence.browser.executed = True
        explanations = InferredExplanations(
            triage_triggered=True,
            reasoning_engine="claude-p",
        )
        cost = CostAccountant.compute_metrics(
            sample_evidence,
            explanations=explanations,
            prompt_tokens=500,
            completion_tokens=200,
        )
        assert cost.tier2_browser_launched is True
        assert cost.tier3_llm_invoked is True
        assert cost.estimated_cost_usd > 0.0005


class TestReportExporter:
    """Test JSON and Markdown report export formatting."""

    def test_export_json_and_markdown(self, sample_evidence, tmp_path):
        overall, status, sub_scores = HealthScorer.compute_all_scores(sample_evidence)
        cost = CostAccountant.compute_metrics(sample_evidence)
        report = HealthReport(
            target_url=sample_evidence.target_url,
            timestamp="2026-10-15T12:00:00Z",
            overall_score=overall,
            status_tier=status,
            sub_scores=sub_scores,
            observed_evidence=sample_evidence,
            inferred_explanations=InferredExplanations(),
            cost_metrics=cost,
            total_execution_ms=250.0,
        )

        json_path = tmp_path / "report.json"
        md_path = tmp_path / "report.md"

        json_str = ReportExporter.export_json(report, json_path)
        md_str = ReportExporter.export_markdown(report, md_path)

        # Check JSON validity
        loaded = json.loads(json_str)
        assert loaded["target_url"] == "https://example.com"
        assert json_path.exists()

        # Check Markdown contents
        assert "# Website Health Audit Report" in md_str
        assert "example.com" in md_str
        assert "Reachability" in md_str
        assert md_path.exists()
