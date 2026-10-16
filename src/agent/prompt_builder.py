"""Constructs dense, high-signal diagnostic prompts for LLM reasoning."""

import json
from src.models.report import ObservedEvidence


class PromptBuilder:
    """Builds token-efficient, context-rich incident diagnosis prompts."""

    @staticmethod
    def build_diagnosis_prompt(evidence: ObservedEvidence, trigger_reason: str) -> str:
        """Assemble structured prompt with observed telemetry and defect symptoms."""
        telemetry = {
            "target_url": evidence.target_url,
            "resolved_ip": evidence.resolved_ip,
            "incident_trigger": trigger_reason,
            "probes": {
                "dns": {
                    "status": evidence.dns.status.value,
                    "records_a": evidence.dns.records_a,
                    "cname": evidence.dns.cname_target,
                    "latency_ms": evidence.dns.latency_ms,
                    "error": evidence.dns.error,
                },
                "ssl": {
                    "status": evidence.ssl.status.value,
                    "is_valid": evidence.ssl.is_valid,
                    "days_until_expiration": evidence.ssl.days_until_expiration,
                    "issuer": evidence.ssl.issuer_name,
                    "error": evidence.ssl.error,
                },
                "http": {
                    "status": evidence.http.status.value,
                    "status_code": evidence.http.status_code,
                    "ttfb_ms": evidence.http.ttfb_ms,
                    "total_latency_ms": evidence.http.total_latency_ms,
                    "spa_detected": evidence.http.spa_detected,
                    "missing_security_headers": evidence.http.missing_security_headers,
                    "redirect_chain": [r.model_dump() for r in evidence.http.redirect_chain],
                    "error": evidence.http.error,
                },
                "browser": {
                    "executed": evidence.browser.executed,
                    "status": evidence.browser.status.value,
                    "page_title": evidence.browser.page_title,
                    "dom_hydrated": evidence.browser.dom_hydrated,
                    "console_errors": [m.model_dump() for m in evidence.browser.console_errors],
                    "uncaught_exceptions": evidence.browser.uncaught_exceptions,
                    "failed_requests": [f.model_dump() for f in evidence.browser.failed_requests],
                    "error": evidence.browser.error,
                }
            }
        }

        telemetry_json = json.dumps(telemetry, indent=2)

        return (
            "You are an expert Site Reliability Engineer (SRE) and Web Security Architect.\n"
            "Analyze the following verifiable ground-truth telemetry gathered from an automated multi-tier health probe.\n\n"
            f"TELEMETRY DATA:\n{telemetry_json}\n\n"
            "TASK:\n"
            "Diagnose the root cause of the incident and provide an actionable developer remediation plan.\n"
            "Respond ONLY with a valid JSON object matching this exact schema:\n"
            "{\n"
            '  "root_cause": "Concise technical explanation of why the failure or degradation occurred",\n'
            '  "incident_category": "DNS_FAILURE | SSL_ERROR | SERVER_ERROR | CLIENT_JS_EXCEPTION | DOM_HYDRATION_FAILURE | HIGH_LATENCY | CONFIG_DEFECT",\n'
            '  "severity": "LOW | MEDIUM | HIGH | CRITICAL",\n'
            '  "impact_assessment": "Clear explanation of how end users and business services are affected",\n'
            '  "remediation_steps": [\n'
            '    "Step 1: Specific command or configuration change to fix the issue",\n'
            '    "Step 2: Verification step"\n'
            "  ]\n"
            "}\n"
        )
