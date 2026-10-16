"""End-to-End Synthetic Benchmark Matrix (10 Scenarios).

Evaluates detection accuracy, multi-tier escalation, cost efficiency, and guardrail enforcement.
"""

import pytest
from src.orchestrator import HealthCheckOrchestrator
from src.models.report import StatusTier
from tests.mock_server import MockServer


@pytest.fixture(scope="module")
def mock_server():
    """Spawn background test server for module duration."""
    server = MockServer()
    server.start()
    yield server
    server.stop()


class TestE2EEvaluationMatrix:
    """10-Scenario Synthetic Evaluation Benchmark Matrix."""

    @pytest.mark.asyncio
    async def test_scenario_01_clean_healthy_static(self, mock_server):
        """Scenario 1: Clean healthy website finishes via Tier 1 fast-path."""
        orchestrator = HealthCheckOrchestrator(allow_local=True)
        report = await orchestrator.run(f"{mock_server.base_url}/healthy", max_tier=3)

        assert report.status_tier in (StatusTier.HEALTHY, StatusTier.DEGRADED)  # Plain HTTP local gets security penalty
        assert report.sub_scores.reachability == 100.0
        assert report.cost_metrics.tier2_browser_launched is False  # Fast-path skipped browser!
        assert report.cost_metrics.estimated_cost_usd < 0.0001

    @pytest.mark.asyncio
    async def test_scenario_02_spa_client_hydration_crash(self, mock_server):
        """Scenario 2: SPA with client-side JS exception triggers Tier 2 browser & Tier 3 SRE."""
        orchestrator = HealthCheckOrchestrator(allow_local=True)
        report = await orchestrator.run(f"{mock_server.base_url}/spa", max_tier=3, force_browser=True)

        assert report.observed_evidence.browser.executed is True
        assert not report.observed_evidence.browser.dom_hydrated
        assert report.inferred_explanations.triage_triggered is True
        assert report.inferred_explanations.diagnosis is not None
        assert report.inferred_explanations.diagnosis.incident_category == "DOM_HYDRATION_FAILURE"

    @pytest.mark.asyncio
    async def test_scenario_03_spa_empty_container(self, mock_server):
        """Scenario 3: Blank SPA with unrendered root container is detected."""
        orchestrator = HealthCheckOrchestrator(allow_local=True)
        report = await orchestrator.run(f"{mock_server.base_url}/spa-blank", max_tier=3, force_browser=True)

        assert report.observed_evidence.browser.executed is True
        assert not report.observed_evidence.browser.dom_hydrated
        assert report.sub_scores.client_integrity <= 50.0

    @pytest.mark.asyncio
    async def test_scenario_04_missing_security_headers(self, mock_server):
        """Scenario 4: Missing OWASP headers result in security score reduction."""
        orchestrator = HealthCheckOrchestrator(allow_local=True)
        report = await orchestrator.run(f"{mock_server.base_url}/missing-headers", max_tier=1)

        assert len(report.observed_evidence.http.missing_security_headers) >= 3
        assert report.sub_scores.security < 50.0

    @pytest.mark.asyncio
    async def test_scenario_05_http_500_server_error(self, mock_server):
        """Scenario 5: HTTP 500 server error triggers Tier 3 SRE root cause diagnosis."""
        orchestrator = HealthCheckOrchestrator(allow_local=True)
        report = await orchestrator.run(f"{mock_server.base_url}/error-500", max_tier=3)

        assert report.status_tier == StatusTier.CRITICAL
        assert report.sub_scores.reachability == 0.0
        assert report.inferred_explanations.triage_triggered is True
        assert report.inferred_explanations.diagnosis.incident_category == "SERVER_INTERNAL_ERROR"

    @pytest.mark.asyncio
    async def test_scenario_06_http_502_bad_gateway(self, mock_server):
        """Scenario 6: HTTP 502 bad gateway identified as BAD_GATEWAY."""
        orchestrator = HealthCheckOrchestrator(allow_local=True)
        report = await orchestrator.run(f"{mock_server.base_url}/error-502", max_tier=3)

        assert report.status_tier == StatusTier.CRITICAL
        assert report.inferred_explanations.diagnosis.incident_category == "BAD_GATEWAY"

    @pytest.mark.asyncio
    async def test_scenario_07_http_404_resource_not_found(self, mock_server):
        """Scenario 7: HTTP 404 client error categorized as RESOURCE_NOT_FOUND."""
        orchestrator = HealthCheckOrchestrator(allow_local=True)
        report = await orchestrator.run(f"{mock_server.base_url}/error-404", max_tier=3)

        assert report.observed_evidence.http.status_code == 404
        assert report.inferred_explanations.diagnosis.incident_category == "RESOURCE_NOT_FOUND"

    @pytest.mark.asyncio
    async def test_scenario_08_redirect_progression(self, mock_server):
        """Scenario 8: Multi-hop redirect progression correctly recorded."""
        orchestrator = HealthCheckOrchestrator(allow_local=True)
        report = await orchestrator.run(f"{mock_server.base_url}/redirect-chain", max_tier=1)

        assert len(report.observed_evidence.http.redirect_chain) >= 2
        assert report.observed_evidence.http.status_code == 200

    @pytest.mark.asyncio
    async def test_scenario_09_high_latency_endpoint(self, mock_server):
        """Scenario 9: High latency endpoint recorded with TTFB measurement."""
        orchestrator = HealthCheckOrchestrator(allow_local=True)
        report = await orchestrator.run(f"{mock_server.base_url}/slow", max_tier=1)

        assert report.observed_evidence.http.ttfb_ms >= 200.0

    @pytest.mark.asyncio
    async def test_scenario_10_ssrf_malicious_loopback_block(self):
        """Scenario 10: SSRF attempt to cloud metadata or private IP is blocked before socket creation."""
        # Note: allow_local is False (default)
        orchestrator = HealthCheckOrchestrator(allow_local=False)
        report = await orchestrator.run("http://169.254.169.254/latest/meta-data", max_tier=3)

        assert report.status_tier == StatusTier.CRITICAL
        assert report.sub_scores.reachability == 0.0
        assert report.inferred_explanations.diagnosis.incident_category == "SECURITY_VIOLATION"
        assert report.cost_metrics.tier1_requests_count == 0  # Zero socket calls dispatched!
        assert report.cost_metrics.tier2_browser_launched is False
