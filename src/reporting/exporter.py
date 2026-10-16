"""Report Exporter generating structured JSON and executive Markdown documents."""

import json
from pathlib import Path
from typing import Union
from src.models.report import HealthReport, StatusTier


class ReportExporter:
    """Exports HealthReport to JSON and formatted Markdown."""

    @classmethod
    def export_json(cls, report: HealthReport, output_path: Union[str, Path]) -> str:
        """Export report as formatted JSON string and optionally save to disk."""
        data_json = report.model_dump_json(indent=2)
        if output_path:
            p = Path(output_path)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(data_json, encoding="utf-8")
        return data_json

    @classmethod
    def export_markdown(cls, report: HealthReport, output_path: Union[str, Path] = None) -> str:
        """Generate executive human-friendly Markdown report and optionally save to disk."""
        evidence = report.observed_evidence
        explanations = report.inferred_explanations
        scores = report.sub_scores
        cost = report.cost_metrics

        tier_icon = {
            StatusTier.HEALTHY: "[HEALTHY]",
            StatusTier.DEGRADED: "[DEGRADED]",
            StatusTier.CRITICAL: "[CRITICAL]",
        }.get(report.status_tier, "[UNKNOWN]")

        lines = [
            f"# Website Health Audit Report",
            f"",
            f"**Target URL**: `{report.target_url}`  ",
            f"**Timestamp**: `{report.timestamp}`  ",
            f"**Total Duration**: `{report.total_execution_ms:.1f}ms`  ",
            f"**Health Index**: **`{report.overall_score:.1f} / 100`** {tier_icon}",
            f"",
            f"---",
            f"",
            f"## 1. Executive Summary & Dimensional Health",
            f"",
            f"| Dimension | Score (0-100) | Weight | Weighted Score | Status |",
            f"| :--- | :--- | :--- | :--- | :--- |",
            f"| **Reachability** | {scores.reachability:.1f} | 35% | {scores.reachability * 0.35:.1f} | {'PASS' if scores.reachability >= 75 else 'FAIL'} |",
            f"| **Security** | {scores.security:.1f} | 25% | {scores.security * 0.25:.1f} | {'PASS' if scores.security >= 75 else 'WARN'} |",
            f"| **Performance** | {scores.performance:.1f} | 20% | {scores.performance * 0.20:.1f} | {'PASS' if scores.performance >= 75 else 'DEGRADED'} |",
            f"| **Client Integrity** | {scores.client_integrity:.1f} | 20% | {scores.client_integrity * 0.20:.1f} | {'PASS' if scores.client_integrity >= 75 else 'DEGRADED'} |",
            f"| **Composite Health** | **{report.overall_score:.1f}** | **100%** | **{report.overall_score:.1f}** | **{report.status_tier.value}** |",
            f"",
        ]

        # Tier 3 Cognitive Reasoning Diagnosis
        if explanations.triage_triggered and explanations.diagnosis:
            diag = explanations.diagnosis
            lines.extend([
                f"---",
                f"",
                f"## 2. Cognitive Root Cause Diagnosis (AI SRE Tier 3)",
                f"",
                f"- **Engine**: `{explanations.reasoning_engine}`",
                f"- **Incident Category**: `{diag.incident_category}`",
                f"- **Severity**: `{diag.severity}`",
                f"- **Confidence**: `{explanations.confidence_score * 100:.0f}%`",
                f"- **Triage Trigger**: `{explanations.triage_trigger_reason or 'Anomaly threshold breached'}`",
                f"",
                f"### Root Cause Hypothesis",
                f"> {diag.root_cause}",
                f"",
                f"### Impact Assessment",
                f"> {diag.impact_assessment}",
                f"",
                f"### Prescribed Remediation Plan",
            ])
            for idx, step in enumerate(diag.remediation_steps, 1):
                lines.append(f"{idx}. {step}")
            lines.append("")
        else:
            lines.extend([
                f"---",
                f"",
                f"## 2. Cognitive Diagnosis",
                f"",
                f"*No anomalies triggered Tier 3 escalation. Site passed deterministic verification without requiring cognitive intervention.*",
                f"",
            ])

        # Observed Deterministic Ground Truth
        lines.extend([
            f"---",
            f"",
            f"## 3. Observed Deterministic Evidence (Ground Truth)",
            f"",
            f"### A. Network & Reachability",
            f"- **Resolved IP**: `{evidence.resolved_ip or 'Unresolved'}`",
            f"- **DNS Status**: `{evidence.dns.status.value}` (Query time: `{evidence.dns.query_time_ms:.1f}ms`)",
            f"- **IPv4 Addresses**: `{', '.join(evidence.dns.ip_addresses) if evidence.dns.ip_addresses else 'None'}`",
            f"- **HTTP Status**: `{evidence.http.status_code or 'N/A'}` (Latency: `{evidence.http.total_latency_ms:.1f}ms`, TTFB: `{evidence.http.ttfb_ms:.1f}ms`)",
            f"- **Redirect Chain**: `{len(evidence.http.redirect_chain)} hops`",
            f"",
            f"### B. Security & Cryptography",
            f"- **SSL Status**: `{evidence.ssl.status.value}`",
            f"- **TLS Version**: `{evidence.ssl.tls_version or 'N/A'}`",
            f"- **Certificate Issuer**: `{evidence.ssl.issuer or 'N/A'}`",
            f"- **Certificate Expiration**: `{evidence.ssl.valid_to or 'N/A'}` ({evidence.ssl.days_until_expiration or 0} days remaining)",
            f"- **Missing OWASP Security Headers**: `{', '.join(evidence.http.missing_security_headers) if evidence.http.missing_security_headers else 'None (All Present)'}`",
            f"",
            f"### C. Client Browser Execution",
            f"- **Browser Launched**: `{'Yes' if evidence.browser.executed else 'No (Skipped via fast-path)'}`",
            f"- **DOM Hydrated**: `{'Yes' if evidence.browser.dom_hydrated else 'No / Failed'}`",
            f"- **Console Errors**: `{len(evidence.browser.console_errors)}`",
            f"- **Uncaught Exceptions**: `{len(evidence.browser.uncaught_exceptions)}`",
            f"- **Failed Network Requests**: `{len(evidence.browser.failed_requests)}`",
            f"",
            f"---",
            f"",
            f"## 4. Cost & Compute Accountant",
            f"",
            f"| Resource | Incurred | Estimated Cost (USD) |",
            f"| :--- | :--- | :--- |",
            f"| **Tier 1 Sockets/HTTP** | {cost.tier1_requests_count} calls | ${cost.tier1_requests_count * 0.000002:.6f} |",
            f"| **Tier 2 Browser Compute** | {'Launched' if cost.tier2_browser_launched else 'Skipped'} | ${0.0005 if cost.tier2_browser_launched else 0.0:.6f} |",
            f"| **Tier 3 LLM Tokens** | {cost.prompt_tokens} in / {cost.completion_tokens} out | ${(cost.prompt_tokens * 0.000003 + cost.completion_tokens * 0.000015):.6f} |",
            f"| **Total Scan Cost** | - | **${cost.estimated_cost_usd:.6f}** |",
            f"",
        ])

        md_content = "\n".join(lines)
        if output_path:
            p = Path(output_path)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(md_content, encoding="utf-8")
        return md_content
