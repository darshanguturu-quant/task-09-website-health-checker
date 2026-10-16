"""Cognitive incident diagnoser combining claude -p with resilient deterministic fallback."""

from typing import Optional
from src.agent.claude_client import ClaudeClient
from src.agent.prompt_builder import PromptBuilder
from src.models.probes import ProbeStatus
from src.models.report import InferredExplanations, LLMDiagnosis, ObservedEvidence


class DeterministicDiagnoser:
    """Expert deterministic heuristic diagnosis engine for offline sandboxes."""

    @classmethod
    def diagnose(cls, evidence: ObservedEvidence, trigger_reason: str) -> LLMDiagnosis:
        """Produce precise SRE root cause analysis and remediation steps deterministically."""
        # 1. DNS Failure
        if evidence.dns.status == ProbeStatus.FAIL:
            return LLMDiagnosis(
                root_cause=f"DNS resolution failure: {evidence.dns.error or 'Host could not be mapped to any valid IP record.'}",
                incident_category="DNS_FAILURE",
                severity="CRITICAL",
                impact_assessment="Target web application is completely unreachable for all clients. Total service outage.",
                remediation_steps=[
                    f"Verify authoritative name server delegation for {evidence.target_url}",
                    "Check DNS registrar zone file for valid A or CNAME resource records",
                    "Run 'dig +trace <domain>' to inspect resolution chain and TTL expiration",
                ],
            )

        # 2. SSL/TLS Certificate Failure
        if evidence.ssl.status == ProbeStatus.FAIL:
            days = evidence.ssl.days_until_expiration
            if days is not None and days < 0:
                cause = f"SSL/TLS certificate expired {abs(days)} day(s) ago (Expired on {evidence.ssl.valid_until})."
            else:
                cause = f"SSL/TLS handshake failure: {evidence.ssl.error or 'Untrusted or invalid certificate authority.'}"
            return LLMDiagnosis(
                root_cause=cause,
                incident_category="SSL_ERROR",
                severity="CRITICAL",
                impact_assessment="Modern web browsers block user access with severe security interstitial warnings (NET::ERR_CERT_COMMON_NAME_INVALID / DATE_INVALID).",
                remediation_steps=[
                    "Renew SSL/TLS certificate immediately via certbot or ACME provider: 'certbot renew --force-renewal'",
                    "Validate web server certificate binding and intermediate CA bundle in Nginx/Apache/Caddy configuration",
                    "Verify automated cron renewal hooks and OCSP stapling status",
                ],
            )

        # 3. HTTP Server Errors (5xx)
        if evidence.http.status_code and evidence.http.status_code >= 500:
            code = evidence.http.status_code
            if code == 500:
                cat = "SERVER_INTERNAL_ERROR"
                desc = "Backend application unhandled exception, uncaught runtime error, or database connection crash."
            elif code in (502, 504):
                cat = "BAD_GATEWAY"
                desc = f"Upstream application gateway timeout or backend process crash (HTTP {code})."
            else:
                cat = "SERVER_ERROR"
                desc = f"HTTP {code} server-side failure."

            return LLMDiagnosis(
                root_cause=f"Upstream server responded with {code}: {desc}",
                incident_category=cat,
                severity="CRITICAL" if code in (500, 502, 503) else "HIGH",
                impact_assessment="End users receive error pages or broken API responses. Core transactional flows are non-functional.",
                remediation_steps=[
                    "Inspect backend service logs: 'journalctl -u backend.service -n 100 --no-pager' or 'docker logs <container>'",
                    "Check upstream reverse proxy upstream status and connection pool limits",
                    "Verify database connection pools, memory pressure, and restart crashed application workers",
                ],
            )

        # 4. HTTP Client Errors (4xx)
        if evidence.http.status_code and evidence.http.status_code >= 400:
            code = evidence.http.status_code
            return LLMDiagnosis(
                root_cause=f"Endpoint returned client error HTTP {code} ({'Not Found' if code == 404 else 'Access Denied'}).",
                incident_category="RESOURCE_NOT_FOUND" if code == 404 else "CONFIG_DEFECT",
                severity="HIGH" if code == 404 else "MEDIUM",
                impact_assessment=f"Users attempting to load this URL cannot access the resource (HTTP {code}).",
                remediation_steps=[
                    "Check URL routing configuration and web server location blocks",
                    "Ensure static assets or Single Page Application fallback routes (index.html rewrite) are configured",
                    "Inspect application route permissions and ACLs",
                ],
            )

        # 5. Client-Side DOM Hydration Failure or JS Exceptions
        if evidence.browser.executed:
            if not evidence.browser.dom_hydrated:
                return LLMDiagnosis(
                    root_cause="Client-side Single Page Application (SPA) failed to hydrate DOM. The root container rendered with zero content.",
                    incident_category="DOM_HYDRATION_FAILURE",
                    severity="CRITICAL",
                    impact_assessment="Users are presented with a completely blank screen ('White Screen of Death') despite HTTP 200 OK status.",
                    remediation_steps=[
                        "Inspect bundle build logs for React/Vue/Angular hydration mismatches",
                        "Verify that all dynamic JS bundle chunks load with correct MIME type (application/javascript)",
                        "Check browser console error traces for unhandled client bootstrapping exceptions",
                    ],
                )
            if evidence.browser.uncaught_exceptions:
                first_exc = evidence.browser.uncaught_exceptions[0]
                return LLMDiagnosis(
                    root_cause=f"Uncaught JavaScript exception in browser runtime: {first_exc}",
                    incident_category="CLIENT_JS_EXCEPTION",
                    severity="HIGH",
                    impact_assessment="Interactive UI components, form submissions, or client-side navigation are broken.",
                    remediation_steps=[
                        "Review source code stack trace corresponding to unhandled exception",
                        "Wrap vulnerable component in React/Vue Error Boundary",
                        "Verify browser API compatibility and polyfills",
                    ],
                )

        # 6. Performance / High Latency
        if evidence.http.ttfb_ms and evidence.http.ttfb_ms > 2000.0:
            return LLMDiagnosis(
                root_cause=f"Severe Time-To-First-Byte latency degradation ({evidence.http.ttfb_ms:.1f}ms).",
                incident_category="HIGH_LATENCY",
                severity="MEDIUM",
                impact_assessment="Substantial user abandonment and degradation of SEO rankings due to sluggish server response.",
                remediation_steps=[
                    "Implement edge CDN caching (Cloudflare, Fastly, AWS CloudFront) for static and dynamic responses",
                    "Optimize backend database queries, add missing indices, and enable Redis response caching",
                    "Profile server CPU, memory, and thread utilization under load",
                ],
            )

        # 7. Generic Security / Header Degradation
        return LLMDiagnosis(
            root_cause="Security posture deficiency: target website is missing recommended OWASP defense-in-depth headers.",
            incident_category="CONFIG_DEFECT",
            severity="LOW",
            impact_assessment="Increased vulnerability to clickjacking, MIME-sniffing, and cross-site scripting (XSS) vectors.",
            remediation_steps=[
                "Configure Strict-Transport-Security (HSTS) with 'max-age=31536000; includeSubDomains'",
                "Add 'X-Content-Type-Options: nosniff' and 'X-Frame-Options: SAMEORIGIN'",
                "Deploy a restrictive Content-Security-Policy (CSP) header",
            ],
        )


class CognitiveDiagnoser:
    """Coordinates prompt generation, LLM invocation via claude -p, and fallback reasoning."""

    def __init__(self, client: Optional[ClaudeClient] = None):
        self.client = client or ClaudeClient()

    def diagnose(self, evidence: ObservedEvidence, trigger_reason: str) -> InferredExplanations:
        """Run cognitive diagnosis on observed evidence."""
        prompt = PromptBuilder.build_diagnosis_prompt(evidence, trigger_reason)

        if self.client.is_available():
            structured = self.client.invoke_structured(prompt)
            if structured and "root_cause" in structured and "remediation_steps" in structured:
                diagnosis = LLMDiagnosis(
                    root_cause=structured.get("root_cause", "Incident detected."),
                    incident_category=structured.get("incident_category", "CONFIG_DEFECT"),
                    severity=structured.get("severity", "MEDIUM"),
                    impact_assessment=structured.get("impact_assessment", "User experience degraded."),
                    remediation_steps=structured.get("remediation_steps", []),
                )
                return InferredExplanations(
                    triage_triggered=True,
                    triage_trigger_reason=trigger_reason,
                    reasoning_engine="claude-p",
                    diagnosis=diagnosis,
                    confidence_score=0.95,
                )

        # Deterministic fallback
        diagnosis = DeterministicDiagnoser.diagnose(evidence, trigger_reason)
        return InferredExplanations(
            triage_triggered=True,
            triage_trigger_reason=trigger_reason,
            reasoning_engine="deterministic-fallback",
            diagnosis=diagnosis,
            confidence_score=0.90,
        )
