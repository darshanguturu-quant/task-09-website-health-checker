"""Unit tests for domain models, validation, and serialization."""

import pytest
from pydantic import ValidationError

from src.models.probes import (
    BrowserResult,
    ConsoleMessage,
    DNSResult,
    FailedRequest,
    HTTPResult,
    ProbeStatus,
    RedirectHop,
    SSLResult,
)
from src.models.report import (
    CostMetrics,
    HealthReport,
    InferredExplanations,
    LLMDiagnosis,
    ObservedEvidence,
    StatusTier,
    SubScores,
)


class TestModels:
    """Validate model creation, field constraints, and evidence separation."""

    def test_dns_result_model(self):
        dns = DNSResult(
            domain="example.com",
            resolved_ips=["93.184.216.34"],
            latency_ms=12.4,
            status=ProbeStatus.PASS,
        )
        assert dns.domain == "example.com"
        assert dns.status == ProbeStatus.PASS
        data = dns.model_dump()
        assert data["resolved_ips"] == ["93.184.216.34"]

    def test_ssl_result_model(self):
        ssl = SSLResult(
            hostname="example.com",
            is_valid=True,
            issuer="DigiCert",
            days_until_expiration=120,
            tls_version="TLSv1.3",
            status=ProbeStatus.PASS,
        )
        assert ssl.is_valid is True
        assert ssl.days_until_expiration == 120

    def test_http_result_model(self):
        http = HTTPResult(
            url="http://example.com",
            final_url="https://example.com",
            status_code=200,
            ttfb_ms=180.5,
            total_latency_ms=250.0,
            redirect_chain=[
                RedirectHop(url="http://example.com", status_code=301, location="https://example.com")
            ],
            security_headers={"Strict-Transport-Security": "max-age=31536000"},
            status=ProbeStatus.PASS,
        )
        assert len(http.redirect_chain) == 1
        assert http.status_code == 200

    def test_browser_result_model(self):
        browser = BrowserResult(
            executed=True,
            reason_for_execution="SPA detected",
            dom_hydrated=True,
            console_errors=[ConsoleMessage(level="error", text="Uncaught TypeError")],
            failed_requests=[FailedRequest(url="https://cdn.example.com/asset.js", failure_text="404 Not Found")],
            status=ProbeStatus.WARN,
        )
        assert browser.executed is True
        assert len(browser.console_errors) == 1
        assert len(browser.failed_requests) == 1

    def test_sub_scores_bounds(self):
        # Valid scores 0-100
        scores = SubScores(reachability=100.0, security=85.0, performance=90.0, client_integrity=95.0)
        assert scores.reachability == 100.0

        # Out-of-bounds score should raise ValidationError
        with pytest.raises(ValidationError):
            SubScores(reachability=105.0, security=85.0, performance=90.0, client_integrity=95.0)

        with pytest.raises(ValidationError):
            SubScores(reachability=-5.0, security=85.0, performance=90.0, client_integrity=95.0)

    def test_report_evidence_vs_explanation_separation(self):
        """Verify strict separation of ground-truth evidence and speculative explanations."""
        dns = DNSResult(domain="example.com", resolved_ips=["93.184.216.34"], latency_ms=10.0)
        ssl = SSLResult(hostname="example.com", is_valid=False, error="Certificate expired", status=ProbeStatus.FAIL)
        http = HTTPResult(url="https://example.com", final_url="https://example.com", status_code=200, ttfb_ms=100.0, total_latency_ms=150.0)
        browser = BrowserResult(executed=False)

        evidence = ObservedEvidence(
            target_url="https://example.com",
            resolved_ip="93.184.216.34",
            dns=dns,
            ssl=ssl,
            http=http,
            browser=browser,
        )

        diagnosis = LLMDiagnosis(
            root_cause="The TLS certificate expired on 2026-10-01.",
            incident_category="SSL_CERTIFICATE_EXPIRED",
            severity="CRITICAL",
            impact_assessment="Users will receive browser security warnings blocking site access.",
            remediation_steps=["Renew certificate via Let's Encrypt / Certbot", "Reload web server"],
        )

        inferred = InferredExplanations(
            triage_triggered=True,
            triage_trigger_reason="SSL probe returned FAIL",
            reasoning_engine="claude-p",
            diagnosis=diagnosis,
            confidence_score=0.98,
        )

        report = HealthReport(
            target_url="https://example.com",
            timestamp="2026-10-15T12:00:00Z",
            overall_score=55.0,
            status_tier=StatusTier.CRITICAL,
            sub_scores=SubScores(reachability=100.0, security=20.0, performance=90.0, client_integrity=100.0),
            observed_evidence=evidence,
            inferred_explanations=inferred,
            cost_metrics=CostMetrics(tier1_requests_count=2, tier3_llm_invoked=True, prompt_tokens=450, completion_tokens=180, estimated_cost_usd=0.002),
            total_execution_ms=1250.0,
        )

        # Confirm fields can serialize to JSON cleanly
        json_output = report.model_dump_json()
        assert "observed_evidence" in json_output
        assert "inferred_explanations" in json_output
        assert "SSL_CERTIFICATE_EXPIRED" in json_output
        assert report.observed_evidence.ssl.is_valid is False
        assert report.inferred_explanations.diagnosis.severity == "CRITICAL"
