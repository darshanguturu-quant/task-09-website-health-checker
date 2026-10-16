"""Core Multi-Tier Health Check Pipeline Orchestrator."""

import asyncio
from datetime import datetime, timezone
from pathlib import Path
import time
from typing import Optional

from src.agent.diagnoser import CognitiveDiagnoser
from src.agent.triage import TriageManager
from src.browser.checker import BrowserChecker
from src.guardrails.ssrf import SSRFGuardrail, SSRFSecurityException
from src.models.probes import BrowserResult, DNSResult, HTTPResult, ProbeStatus, SSLResult
from src.models.report import CostMetrics, HealthReport, InferredExplanations, LLMDiagnosis, ObservedEvidence, StatusTier, SubScores
from src.probers.dns_probe import DNSProber
from src.probers.http_probe import HTTPProber
from src.probers.ssl_probe import SSLProber
from src.reporting.exporter import ReportExporter
from src.reporting.metrics import CostAccountant
from src.reporting.scoring import HealthScorer


class HealthCheckOrchestrator:
    """Coordinates execution across SSRF guardrails, Tier 1 fast probers,
    Tier 2 selective browser validation, Tier 3 cognitive diagnosis, and Tier 4 scoring."""

    def __init__(self, allow_local: bool = False):
        self.allow_local = allow_local
        self.guardrail = SSRFGuardrail(allow_local=allow_local)
        self.dns_prober = DNSProber()
        self.ssl_prober = SSLProber()
        self.http_prober = HTTPProber()
        self.browser_checker = BrowserChecker()
        self.diagnoser = CognitiveDiagnoser()

    async def run(
        self,
        url: str,
        max_tier: int = 3,
        force_browser: bool = False,
        force_llm: bool = False,
        output_dir: Optional[str] = None,
    ) -> HealthReport:
        """Execute tiered health check against the target URL."""
        start_time = time.perf_counter()
        timestamp_iso = datetime.now(timezone.utc).isoformat()

        # Normalize URL scheme
        url_normalized = url.strip()
        if not url_normalized.startswith(("http://", "https://")):
            url_normalized = f"https://{url_normalized}"

        # 1. Pre-flight SSRF Validation
        resolved_ip = None
        try:
            _, validated_ips = self.guardrail.validate_url_and_pin_ip(url_normalized)
            if validated_ips:
                resolved_ip = validated_ips[0]
        except SSRFSecurityException as e:
            # Blocked by SSRF guardrail - emit security abort report immediately
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
            evidence = ObservedEvidence(
                target_url=url_normalized,
                resolved_ip=None,
                dns=DNSResult(domain=url_normalized, status=ProbeStatus.FAIL, error=str(e)),
                ssl=SSLResult(hostname=url_normalized, status=ProbeStatus.FAIL, error=str(e)),
                http=HTTPResult(url=url_normalized, final_url=url_normalized, status=ProbeStatus.FAIL, error=str(e)),
                browser=BrowserResult(executed=False, status=ProbeStatus.FAIL, error="Skipped due to SSRF abort"),
            )
            sub_scores = SubScores(reachability=0.0, security=0.0, performance=0.0, client_integrity=0.0)
            diagnosis = LLMDiagnosis(
                root_cause=f"SSRF Policy Violation: {str(e)}",
                incident_category="SECURITY_VIOLATION",
                severity="CRITICAL",
                impact_assessment="Target requested is a restricted internal or loopback address. Probing blocked.",
                remediation_steps=[
                    "Ensure target domain maps to a publicly routable IP address",
                    "If testing on localhost, pass the --allow-local-testing flag",
                ],
            )
            explanations = InferredExplanations(
                triage_triggered=True,
                triage_trigger_reason="SSRF Guardrail Abort",
                reasoning_engine="deterministic-guardrail",
                diagnosis=diagnosis,
                confidence_score=1.0,
            )
            cost_metrics = CostMetrics(
                tier1_requests_count=0,
                tier2_browser_launched=False,
                tier3_llm_invoked=False,
                estimated_cost_usd=0.0,
            )
            report = HealthReport(
                target_url=url_normalized,
                timestamp=timestamp_iso,
                overall_score=0.0,
                status_tier=StatusTier.CRITICAL,
                sub_scores=sub_scores,
                observed_evidence=evidence,
                inferred_explanations=explanations,
                cost_metrics=cost_metrics,
                total_execution_ms=duration_ms,
            )
            if output_dir:
                ReportExporter.export_json(report, Path(output_dir) / "report.json")
                ReportExporter.export_markdown(report, Path(output_dir) / "report.md")
            return report

        # 2. Tier 1 Fast Deterministic Probes (Concurrent DNS, SSL, and HTTP)
        is_https = url_normalized.lower().startswith("https://")

        async def run_ssl():
            if is_https:
                return await self.ssl_prober.probe(url_normalized)
            return SSLResult(
                hostname=url_normalized,
                is_valid=False,
                status=ProbeStatus.PASS,
                error="Plaintext HTTP protocol (No SSL)",
            )

        dns_task = asyncio.create_task(self.dns_prober.probe(url_normalized))
        ssl_task = asyncio.create_task(run_ssl())
        http_task = asyncio.create_task(self.http_prober.probe(url_normalized))

        dns_res, ssl_res, http_res = await asyncio.gather(dns_task, ssl_task, http_task)

        if not resolved_ip and dns_res.ip_addresses:
            resolved_ip = dns_res.ip_addresses[0]

        # 3. Tier 2 Selective Browser Probing
        browser_res: BrowserResult
        if max_tier >= 2:
            should_run_browser, browser_reason = BrowserChecker.should_escalate(http_res, force_browser=force_browser)
            if should_run_browser:
                screenshot_dir = Path(output_dir) / "screenshots" if output_dir else None
                browser_res = await self.browser_checker.check(
                    url_normalized,
                    reason=browser_reason,
                    screenshot_dir=screenshot_dir,
                )
            else:
                browser_res = BrowserResult(
                    executed=False,
                    reason_for_execution="Fast-path: Static site passed Tier 1 without requiring browser execution",
                    dom_hydrated=True,
                    status=ProbeStatus.PASS,
                )
        else:
            browser_res = BrowserResult(
                executed=False,
                reason_for_execution="Tier 2 skipped by max_tier constraint",
                dom_hydrated=True,
                status=ProbeStatus.PASS,
            )

        # Assemble Evidence
        evidence = ObservedEvidence(
            target_url=url_normalized,
            resolved_ip=resolved_ip,
            dns=dns_res,
            ssl=ssl_res,
            http=http_res,
            browser=browser_res,
        )

        # 4. Tier 4 Health Scoring
        overall_score, status_tier, sub_scores = HealthScorer.compute_all_scores(evidence)

        # 5. Tier 3 Cognitive Diagnosis
        explanations: InferredExplanations
        if max_tier >= 3:
            should_diagnose, triage_reason = TriageManager.should_diagnose(
                evidence,
                sub_scores=sub_scores,
                force_llm=force_llm,
            )
            if should_diagnose:
                explanations = self.diagnoser.diagnose(evidence, triage_reason or "Anomaly detected")
            else:
                explanations = InferredExplanations(
                    triage_triggered=False,
                    triage_trigger_reason=None,
                    reasoning_engine="none",
                )
        else:
            explanations = InferredExplanations(
                triage_triggered=False,
                triage_trigger_reason="Tier 3 skipped by max_tier constraint",
                reasoning_engine="none",
            )

        # 6. Cost & Compute Accountant
        cost_metrics = CostAccountant.compute_metrics(evidence, explanations)

        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)

        # 7. Construct Final Report
        report = HealthReport(
            target_url=url_normalized,
            timestamp=timestamp_iso,
            overall_score=overall_score,
            status_tier=status_tier,
            sub_scores=sub_scores,
            observed_evidence=evidence,
            inferred_explanations=explanations,
            cost_metrics=cost_metrics,
            total_execution_ms=duration_ms,
        )

        # 8. Export Reports
        if output_dir:
            ReportExporter.export_json(report, Path(output_dir) / "report.json")
            ReportExporter.export_markdown(report, Path(output_dir) / "report.md")

        return report
