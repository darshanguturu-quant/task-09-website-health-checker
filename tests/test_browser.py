"""Unit and integration tests for Tier 2 Selective Browser Engine."""

import pytest
from src.browser.checker import BrowserChecker
from src.models.probes import HTTPResult, ProbeStatus, RedirectHop
from tests.mock_server import run_mock_server


class TestBrowserChecker:
    """Test suite for BrowserChecker heuristic escalation and execution."""

    def test_should_escalate_heuristics(self):
        """Verify selective escalation logic prevents wasteful browser launches."""
        checker = BrowserChecker()

        # 1. Static HTML with 200 OK -> Should NOT escalate
        healthy_http = HTTPResult(
            url="https://example.com",
            final_url="https://example.com",
            status_code=200,
            ttfb_ms=120.0,
            total_latency_ms=150.0,
            is_spa=False,
        )
        should_run, reason = checker.should_escalate(healthy_http)
        assert not should_run
        assert reason is None

        # 2. SPA detected -> Should escalate
        spa_http = HTTPResult(
            url="https://example.com/app",
            final_url="https://example.com/app",
            status_code=200,
            is_spa=True,
            spa_markers=['<div id="root"> (React)'],
        )
        should_run, reason = checker.should_escalate(spa_http)
        assert should_run
        assert "Single-Page Application" in reason

        # 3. HTTP 500 error -> Should escalate
        err_http = HTTPResult(
            url="https://example.com/err",
            final_url="https://example.com/err",
            status_code=500,
        )
        should_run, reason = checker.should_escalate(err_http)
        assert should_run
        assert "500" in reason

        # 4. Excessive redirect chain -> Should escalate
        chain_http = HTTPResult(
            url="https://example.com/redir",
            final_url="https://example.com/final",
            status_code=200,
            redirect_chain=[
                RedirectHop(url="https://example.com/1", status_code=301),
                RedirectHop(url="https://example.com/2", status_code=302),
                RedirectHop(url="https://example.com/3", status_code=307),
                RedirectHop(url="https://example.com/4", status_code=308),
            ],
        )
        should_run, reason = checker.should_escalate(chain_http)
        assert should_run
        assert "Excessive redirect chain" in reason

        # 5. Forced browser override -> Should escalate
        should_run, reason = checker.should_escalate(healthy_http, force_browser=True)
        assert should_run
        assert "Forced" in reason

    @pytest.mark.asyncio
    async def test_browser_check_healthy_page(self):
        """Verify Playwright execution against a healthy mock web page."""
        checker = BrowserChecker()
        async with run_mock_server() as base_url:
            res = await checker.check(f"{base_url}/healthy", reason="Test healthy")
            assert res.executed is True
            assert res.status == ProbeStatus.PASS
            assert res.page_title == "Healthy App"
            assert res.dom_hydrated is True
            assert len(res.uncaught_exceptions) == 0

    @pytest.mark.asyncio
    async def test_browser_check_spa_hydration_crash(self):
        """Verify detection of JavaScript exceptions and failed client hydration."""
        checker = BrowserChecker()
        async with run_mock_server() as base_url:
            res = await checker.check(f"{base_url}/spa", reason="Test SPA crash")
            assert res.executed is True
            assert res.status == ProbeStatus.FAIL
            assert not res.dom_hydrated
            assert len(res.uncaught_exceptions) > 0
            assert "ClientHydrationCrash" in res.uncaught_exceptions[0]

    @pytest.mark.asyncio
    async def test_browser_check_unreachable_endpoint(self):
        """Verify graceful exception handling when browser cannot reach endpoint."""
        checker = BrowserChecker()
        # Invalid host/port that refuses connection
        res = await checker.check("http://127.0.0.1:59999/unreachable", timeout_ms=2000)
        assert res.executed is True
        assert res.status == ProbeStatus.FAIL
        assert "Browser execution failed" in res.error
