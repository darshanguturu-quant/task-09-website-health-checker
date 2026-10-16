"""Tier 3: Anomaly triage and escalation decision engine."""

from typing import Optional, Tuple
from src.models.probes import ProbeStatus
from src.models.report import ObservedEvidence, SubScores


class TriageManager:
    """Evaluates multi-tier evidence to decide if cognitive LLM diagnosis is required."""

    @staticmethod
    def should_diagnose(
        evidence: ObservedEvidence,
        sub_scores: Optional[SubScores] = None,
        force_llm: bool = False,
    ) -> Tuple[bool, Optional[str]]:
        """Return (should_run_llm, trigger_reason)."""
        if force_llm:
            return True, "Forced LLM reasoning via user request"

        # Check DNS failure
        if evidence.dns.status == ProbeStatus.FAIL:
            return True, f"DNS resolution failure: {evidence.dns.error or 'Unresolvable host'}"

        # Check SSL failure
        if evidence.ssl.status == ProbeStatus.FAIL:
            return True, f"SSL/TLS failure: {evidence.ssl.error or 'Invalid/expired certificate'}"

        # Check HTTP error status code
        if evidence.http.status_code and evidence.http.status_code >= 400:
            return True, f"HTTP error response: {evidence.http.status_code}"

        # Check HTTP connection failure
        if evidence.http.status == ProbeStatus.FAIL:
            return True, f"HTTP connection failure: {evidence.http.error or 'Connection refused'}"

        # Check browser client-side hydration or exceptions
        if evidence.browser.executed:
            if not evidence.browser.dom_hydrated:
                return True, "Client-side Single Page Application DOM hydration failure"
            if evidence.browser.uncaught_exceptions:
                return True, f"{len(evidence.browser.uncaught_exceptions)} uncaught browser JavaScript exception(s)"

        # Check overall sub-scores if available
        if sub_scores:
            min_subscore = min(sub_scores.reachability, sub_scores.security, sub_scores.performance, sub_scores.client_integrity)
            if min_subscore < 70.0:
                return True, f"Sub-score degradation detected (minimum dimension score: {min_subscore:.1f}/100)"

        return False, None
