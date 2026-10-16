"""Tier 4: Multi-dimensional Health Scoring Engine."""

from typing import Tuple
from src.config import settings
from src.models.probes import ProbeStatus
from src.models.report import ObservedEvidence, StatusTier, SubScores


class HealthScorer:
    """Calculates normalized sub-scores and composite health index (0 - 100)."""

    @classmethod
    def calculate_reachability(cls, evidence: ObservedEvidence) -> float:
        """Score reachability based on DNS resolution, HTTP status, and connectivity."""
        if evidence.dns.status == ProbeStatus.FAIL or evidence.http.status == ProbeStatus.FAIL:
            return 0.0

        score = 0.0
        # DNS points (max 25)
        if evidence.dns.status == ProbeStatus.PASS:
            score += 25.0
        elif evidence.dns.status == ProbeStatus.WARN:
            score += 15.0

        # HTTP points (max 75)
        status_code = evidence.http.status_code
        if status_code:
            if 200 <= status_code < 300:
                score += 75.0
            elif 300 <= status_code < 400:
                # Redirect - minor deduction for excessive hops
                hops = len(evidence.http.redirect_chain)
                score += max(35.0, 70.0 - (hops * 5.0))
            elif 400 <= status_code < 500:
                score += 20.0  # Client error
            else:
                score += 0.0   # Server 5xx error

        return round(min(100.0, max(0.0, score)), 2)

    @classmethod
    def calculate_security(cls, evidence: ObservedEvidence) -> float:
        """Score security based on SSL/TLS validity, expiration horizon, and OWASP headers."""
        # Non-HTTPS endpoint receives heavy penalty
        if not evidence.target_url.lower().startswith("https://"):
            return 25.0

        score = 0.0
        # TLS points (max 50)
        if evidence.ssl.is_valid:
            score += 30.0
            days = evidence.ssl.days_until_expiration or 0
            if days >= 30:
                score += 20.0
            elif days >= 7:
                score += 10.0
            elif days >= 0:
                score += 5.0
        elif evidence.ssl.status == ProbeStatus.FAIL:
            score += 0.0

        # Security Headers points (max 50, 10 per core header)
        total_headers = 5
        missing_count = len(evidence.http.missing_security_headers)
        present_count = max(0, total_headers - missing_count)
        score += (present_count / total_headers) * 50.0

        return round(min(100.0, max(0.0, score)), 2)

    @classmethod
    def calculate_performance(cls, evidence: ObservedEvidence) -> float:
        """Score performance based on Time-To-First-Byte (TTFB) and total latency."""
        ttfb = evidence.http.ttfb_ms
        if ttfb is None or ttfb <= 0:
            return 50.0

        if ttfb <= 200.0:
            score = 100.0
        elif ttfb <= 500.0:
            score = 90.0 - ((ttfb - 200.0) / 300.0) * 15.0
        elif ttfb <= 1500.0:
            score = 75.0 - ((ttfb - 500.0) / 1000.0) * 30.0
        elif ttfb <= 3000.0:
            score = 45.0 - ((ttfb - 1500.0) / 1500.0) * 25.0
        else:
            score = max(5.0, 20.0 - ((ttfb - 3000.0) / 2000.0) * 15.0)

        return round(min(100.0, max(0.0, score)), 2)

    @classmethod
    def calculate_client_integrity(cls, evidence: ObservedEvidence) -> float:
        """Score client-side integrity based on DOM hydration, console errors, and exceptions."""
        if not evidence.browser.executed:
            # If browser check was not triggered, client integrity mirrors reachability & status
            return 100.0 if evidence.http.status == ProbeStatus.PASS else 60.0

        score = 100.0
        # DOM Hydration (critical: -50 if failed)
        if not evidence.browser.dom_hydrated:
            score -= 50.0

        # Uncaught exceptions (-30 for first, -10 for subsequent)
        if evidence.browser.uncaught_exceptions:
            score -= min(40.0, 30.0 + len(evidence.browser.uncaught_exceptions) * 5.0)

        # Console errors (-15 if errors exist)
        if evidence.browser.console_errors:
            score -= min(20.0, len(evidence.browser.console_errors) * 5.0)

        # Failed asset requests (-10)
        if evidence.browser.failed_requests:
            score -= min(15.0, len(evidence.browser.failed_requests) * 5.0)

        return round(min(100.0, max(0.0, score)), 2)

    @classmethod
    def compute_all_scores(cls, evidence: ObservedEvidence) -> Tuple[float, StatusTier, SubScores]:
        """Compute all 4 dimensional sub-scores and weighted composite health index."""
        r_score = cls.calculate_reachability(evidence)
        s_score = cls.calculate_security(evidence)
        p_score = cls.calculate_performance(evidence)
        c_score = cls.calculate_client_integrity(evidence)

        sub_scores = SubScores(
            reachability=r_score,
            security=s_score,
            performance=p_score,
            client_integrity=c_score,
        )

        overall = (
            (r_score * settings.weights.reachability)
            + (s_score * settings.weights.security)
            + (p_score * settings.weights.performance)
            + (c_score * settings.weights.client_integrity)
        )
        overall = round(min(100.0, max(0.0, overall)), 2)

        # Classify status tier
        if r_score == 0.0 or overall < 55.0:
            status_tier = StatusTier.CRITICAL
        elif overall < 85.0:
            status_tier = StatusTier.DEGRADED
        else:
            status_tier = StatusTier.HEALTHY

        return overall, status_tier, sub_scores
