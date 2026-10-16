"""Unit tests for Tier 3 Cognitive Reasoning Layer and Triage Engine."""

from unittest.mock import MagicMock
import pytest

from src.agent.claude_client import ClaudeClient
from src.agent.diagnoser import CognitiveDiagnoser, DeterministicDiagnoser
from src.agent.prompt_builder import PromptBuilder
from src.agent.triage import TriageManager
from src.models.probes import BrowserResult, DNSResult, HTTPResult, ProbeStatus, SSLResult
from src.models.report import ObservedEvidence, SubScores


@pytest.fixture
def base_evidence():
    """Healthy baseline evidence fixture."""
    return ObservedEvidence(
        target_url="https://example.com",
        resolved_ip="93.184.216.34",
        dns=DNSResult(domain="example.com", resolved_ips=["93.184.216.34"], status=ProbeStatus.PASS),
        ssl=SSLResult(hostname="example.com", is_valid=True, days_until_expiration=90, status=ProbeStatus.PASS),
        http=HTTPResult(url="https://example.com", final_url="https://example.com", status_code=200, status=ProbeStatus.PASS),
        browser=BrowserResult(executed=False, dom_hydrated=True, status=ProbeStatus.PASS),
    )


class TestTriageManager:
    """Test anomaly detection and escalation thresholds."""

    def test_healthy_site_does_not_trigger_triage(self, base_evidence):
        sub_scores = SubScores(reachability=100.0, security=90.0, performance=95.0, client_integrity=100.0)
        should_run, reason = TriageManager.should_diagnose(base_evidence, sub_scores)
        assert not should_run
        assert reason is None

    def test_dns_failure_triggers_triage(self, base_evidence):
        base_evidence.dns.status = ProbeStatus.FAIL
        base_evidence.dns.error = "NXDOMAIN"
        should_run, reason = TriageManager.should_diagnose(base_evidence)
        assert should_run
        assert "DNS" in reason

    def test_ssl_failure_triggers_triage(self, base_evidence):
        base_evidence.ssl.status = ProbeStatus.FAIL
        base_evidence.ssl.error = "Certificate has expired"
        should_run, reason = TriageManager.should_diagnose(base_evidence)
        assert should_run
        assert "SSL/TLS" in reason

    def test_http_500_triggers_triage(self, base_evidence):
        base_evidence.http.status_code = 500
        should_run, reason = TriageManager.should_diagnose(base_evidence)
        assert should_run
        assert "500" in reason

    def test_dom_hydration_failure_triggers_triage(self, base_evidence):
        base_evidence.browser.executed = True
        base_evidence.browser.dom_hydrated = False
        should_run, reason = TriageManager.should_diagnose(base_evidence)
        assert should_run
        assert "hydration" in reason.lower()

    def test_sub_score_degradation_triggers_triage(self, base_evidence):
        sub_scores = SubScores(reachability=100.0, security=50.0, performance=95.0, client_integrity=100.0)
        should_run, reason = TriageManager.should_diagnose(base_evidence, sub_scores)
        assert should_run
        assert "Sub-score degradation" in reason


class TestPromptBuilder:
    """Test structured telemetry prompt construction."""

    def test_build_diagnosis_prompt_includes_all_telemetry(self, base_evidence):
        prompt = PromptBuilder.build_diagnosis_prompt(base_evidence, "HTTP error response: 502")
        assert "example.com" in prompt
        assert "HTTP error response: 502" in prompt
        assert "telemetry" in prompt.lower()
        assert "remediation_steps" in prompt


class TestDeterministicDiagnoser:
    """Test expert heuristic SRE diagnostic reasoning."""

    def test_diagnose_dns_failure(self, base_evidence):
        base_evidence.dns.status = ProbeStatus.FAIL
        base_evidence.dns.error = "Non-existent domain"
        diag = DeterministicDiagnoser.diagnose(base_evidence, "DNS resolution failure")
        assert diag.incident_category == "DNS_FAILURE"
        assert diag.severity == "CRITICAL"
        assert len(diag.remediation_steps) >= 2

    def test_diagnose_ssl_expired(self, base_evidence):
        base_evidence.ssl.status = ProbeStatus.FAIL
        base_evidence.ssl.days_until_expiration = -5
        diag = DeterministicDiagnoser.diagnose(base_evidence, "SSL expired")
        assert diag.incident_category == "SSL_ERROR"
        assert diag.severity == "CRITICAL"
        assert any("certbot" in step for step in diag.remediation_steps)

    def test_diagnose_server_500(self, base_evidence):
        base_evidence.http.status_code = 500
        diag = DeterministicDiagnoser.diagnose(base_evidence, "HTTP error response: 500")
        assert diag.incident_category == "SERVER_INTERNAL_ERROR"
        assert diag.severity == "CRITICAL"

    def test_diagnose_server_502(self, base_evidence):
        base_evidence.http.status_code = 502
        diag = DeterministicDiagnoser.diagnose(base_evidence, "HTTP error response: 502")
        assert diag.incident_category == "BAD_GATEWAY"
        assert diag.severity == "CRITICAL"

    def test_diagnose_dom_hydration_crash(self, base_evidence):
        base_evidence.browser.executed = True
        base_evidence.browser.dom_hydrated = False
        diag = DeterministicDiagnoser.diagnose(base_evidence, "Hydration failure")
        assert diag.incident_category == "DOM_HYDRATION_FAILURE"
        assert diag.severity == "CRITICAL"


class TestCognitiveDiagnoser:
    """Test cognitive diagnoser fallback and claude client coordination."""

    def test_fallback_when_claude_unavailable(self, base_evidence):
        mock_client = MagicMock(spec=ClaudeClient)
        mock_client.is_available.return_value = False

        diagnoser = CognitiveDiagnoser(client=mock_client)
        base_evidence.http.status_code = 500
        explanations = diagnoser.diagnose(base_evidence, "HTTP 500")

        assert explanations.triage_triggered is True
        assert explanations.reasoning_engine == "deterministic-fallback"
        assert explanations.diagnosis is not None
        assert explanations.diagnosis.incident_category == "SERVER_INTERNAL_ERROR"

    def test_claude_client_structured_response(self, base_evidence):
        mock_client = MagicMock(spec=ClaudeClient)
        mock_client.is_available.return_value = True
        mock_client.invoke_structured.return_value = {
            "root_cause": "Database connection pool exhausted under spike",
            "incident_category": "DATABASE_OVERLOAD",
            "severity": "CRITICAL",
            "impact_assessment": "Checkout transactions failing",
            "remediation_steps": ["Scale connection pool size", "Restart database worker"],
        }

        diagnoser = CognitiveDiagnoser(client=mock_client)
        base_evidence.http.status_code = 500
        explanations = diagnoser.diagnose(base_evidence, "HTTP 500")

        assert explanations.triage_triggered is True
        assert explanations.reasoning_engine == "claude-p"
        assert explanations.diagnosis.root_cause == "Database connection pool exhausted under spike"
        assert explanations.diagnosis.incident_category == "DATABASE_OVERLOAD"
        assert len(explanations.diagnosis.remediation_steps) == 2
