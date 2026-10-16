# Product Requirements Document (PRD)
## Task 9: Website Health Checker — Hybrid Tiered Agent

---

## 1. Executive Summary & Objective

The **Website Health Checker** is an intelligent, multi-tier agentic system engineered to assess, diagnose, and report on the operational health, security, performance, and client-side integrity of any target web application or URL. 

Rather than relying purely on brittle scripts or costly, slow end-to-end LLM evaluations, this system utilizes a **Hybrid Tiered Architecture**:
1. **Tier 1 (Deterministic Fast Path)**: Ultra-fast, asynchronous network, DNS, SSL/TLS, and HTTP header probes.
2. **Tier 2 (Selective Browser Path)**: Playwright-driven headless browser inspection, triggered selectively for dynamic single-page applications (SPAs), hydration failures, console errors, or network regressions.
3. **Tier 3 (Cognitive Reasoning Layer)**: Targeted LLM anomaly diagnosis and remediation planning via `claude -p` (leveraging `CLAUDE_KEY`), invoked strictly when degradations or anomalies require contextual intelligence.
4. **Tier 4 (Evidence-Based Synthesis & Reporting)**: Multi-dimensional scoring (0–100), latency breakdown, token and compute cost accounting, and dual output (machine-readable JSON and human-friendly Markdown).

### Primary Optimization Goals
- **Maximum Accuracy**: Near-zero false positives through multi-layer verification and cross-validation between deterministic probes and rendered DOM states.
- **Minimum Latency**: Sub-1.5 second execution for healthy websites (Tier 1 only).
- **Lowest Operational Cost**: Zero LLM token spend on healthy runs; selective token budgeting on anomalies.
- **Production Reliability & Security**: Strict SSRF guardrails, timeout boundaries, graceful degradation, and resilient error recovery.
- **Meaningful Agentic Capabilities**: Autonomous triage, conditional test path escalation, root cause hypothesis generation, and actionable remediation guidance.

---

## 2. Target User Personas & Use Cases

| Persona | Primary Goal | Usage Pattern |
| :--- | :--- | :--- |
| **Site Reliability Engineer (SRE)** | Instant outage triage, root cause identification, and certificate expiration alerts | CLI tool, automated cron runner, incident response webhook |
| **DevOps / CI/CD Engineer** | Deployment verification gating (smoke test) in pipelines before promoting canary builds | Headless non-interactive execution with structured exit codes and JSON reports |
| **Engineering Lead / Executive** | High-level health index, uptime compliance, security posture, and cost transparency | Clean Markdown executive summaries and slide-ready status metrics |

---

## 3. Scope of Health Checks

The system defines a comprehensive scope spanning four core operational dimensions:

### 3.1 Network & Infrastructure (Tier 1)
- **DNS Resolution**: IPv4 (`A`) and IPv6 (`AAAA`) lookup validation, resolution latency, and DNS error handling (`NXDOMAIN`, timeouts).
- **SSL/TLS Certificate Health**: Certificate chain validity, issuer details, cipher suite handshake, and expiration window warnings (< 30 days, < 7 days, expired).
- **Port & Transport Reachability**: TCP socket connect times and connection security.

### 3.2 Protocol & HTTP Delivery (Tier 1)
- **HTTP Status Codes**: Accurate detection of 2xx success, 3xx redirect loops, 4xx client errors, and 5xx server faults.
- **Redirect Chain Analysis**: Full tracking of redirect hops, destination protocol enforcement (HTTP -> HTTPS), and circular redirect traps.
- **Security Headers**: Inspection and compliance scoring for `Content-Security-Policy` (CSP), `Strict-Transport-Security` (HSTS), `X-Frame-Options`, `X-Content-Type-Options`, and `Referrer-Policy`.
- **Response Latency & TTFB**: Time-to-first-byte (TTFB), total download latency, and payload size metrics.

### 3.3 Dynamic Client-Side Integrity (Tier 2 — Selective)
- **SPA & DOM Hydration**: Detection of empty root elements (`<div id="root"></div>`), JavaScript framework errors, and hydration crashes.
- **Console Errors & Uncaught Exceptions**: Interception of client-side JavaScript `window.onerror`, unhandled promise rejections, and CSP violation warnings.
- **Network Asset Failures**: Identification of 404/500 errors on critical assets (bundled scripts, styles, external API calls, fonts).
- **Visual Evidence & Rendering**: Full-page viewport screenshot capture on failure, layout shift anomalies, and basic interactive element checks (e.g., search/login button presence).

### 3.4 Root Cause Analysis & Remediation (Tier 3 — Cognitive)
- **Anomaly Diagnosis**: Deep contextual analysis correlating HTTP codes, network logs, and console stack traces.
- **Incident Categorization**: Precise classification (e.g., `INFRASTRUCTURE_OUTAGE`, `DNS_FAILURE`, `SSL_EXPIRED`, `SPA_HYDRATION_FAILURE`, `SECURITY_MISCONFIGURATION`, `UPSTREAM_API_ERROR`).
- **Remediation Roadmap**: Step-by-step developer-friendly instructions to fix detected issues immediately.

---

## 4. The 4-Tier Hybrid Model & Escalation Logic

```mermaid
flowchart TD
    Start([Input Target URL]) --> Guardrail[SSRF & Input Guardrail]
    Guardrail -->|Invalid/Blocked| BlockedReport[Security Block Report & Exit]
    Guardrail -->|Allowed| Tier1[Tier 1: Async Deterministic Engine]
    
    Tier1 --> CheckT1{Tier 1 Anomalies or SPA?}
    CheckT1 -->|Clean & Static Site| Tier4[Tier 4: Synthesis & Reporting]
    CheckT1 -->|SPA detected / 4xx / 5xx / Redirect issue| Tier2[Tier 2: Selective Playwright Engine]
    
    Tier2 --> CheckT2{Any Failures or Anomalies?}
    CheckT2 -->|All Validated OK| Tier4
    CheckT2 -->|Defect / Regression / Error Detected| Tier3[Tier 3: LLM Cognitive Reasoning claude -p]
    
    Tier3 --> Tier4
    Tier4 --> Done([Output JSON & Markdown Report])
```

### Escalation Trigger Criteria:
- **Tier 1 -> Tier 2 Escalation**:
  - Response body contains SPA markers (e.g., `<div id="root"></div>`, `<div id="app"></div>`, script bundles with minimal raw HTML).
  - HTTP status is abnormal (3xx redirect chain > 3 hops, 4xx, 5xx).
  - TTFB exceeds acceptable threshold (> 2000ms).
  - Deterministic check hints at client-side routing.
  - Flag `--full-scan` or `--browser` explicitly passed by user.
- **Tier 2 -> Tier 3 Escalation**:
  - Any fatal error in Tier 1 (e.g., SSL expired, connection refused, 502 Bad Gateway).
  - Uncaught client-side JavaScript exceptions or missing critical bundles in Tier 2.
  - Health score drops below 85.
  - Flag `--ai-analysis` explicitly passed.

---

## 5. Functional Requirements

- **FR-1: Asynchronous Execution**: Deterministic checks must run concurrently using non-blocking asynchronous I/O (`aiohttp`, `asyncio`).
- **FR-2: Dynamic Browser Automation**: Browser checks must execute in headless Chromium via Playwright, capturing logs, network calls, and screenshots without user intervention.
- **FR-3: Claude CLI Integration**: LLM reasoning must interface with `claude -p` using the provided `CLAUDE_KEY` environment configuration, passing structured markdown/JSON prompts and enforcing concise token limits.
- **FR-4: Multi-Dimensional Health Scoring**:
  $$\text{Health Score} = 0.30 \times S_{\text{reachability}} + 0.25 \times S_{\text{security}} + 0.20 \times S_{\text{performance}} + 0.25 \times S_{\text{client\_integrity}}$$
  Scores range from 0 to 100 with clear status tiers: Healthy (90–100), Degraded (70–89), Critical (0–69).
- **FR-5: Dual Format Reporting**:
  - **Machine-readable JSON**: Detailed telemetry, timestamps, status flags, metrics, and evidence paths.
  - **Human-friendly Markdown**: Executive summary, scorecard table, diagnostic breakdown, and remediation commands.
- **FR-6: Flexible CLI Interface**: Clean CLI accepting options such as `--url`, `--output-dir`, `--tier`, `--headless`, `--timeout`, and `--json`.

---

## 6. Non-Functional Requirements (NFRs)

- **NFR-1 (Latency)**:
  - Fast-path execution (Tier 1 only): $\le 1.5$ seconds.
  - Browser-path execution (Tiers 1 + 2): $\le 8.0$ seconds.
  - Full-path execution (Tiers 1 + 2 + 3): $\le 15.0$ seconds.
- **NFR-2 (Cost Efficiency)**:
  - Default cost for healthy websites: \$0.00 (zero LLM calls).
  - Anomaly triage cost: $\le 1,200$ prompt tokens + $\le 400$ completion tokens per incident.
- **NFR-3 (Reliability & Robustness)**:
  - Strict timeout boundaries per tier (Tier 1: 5s, Tier 2: 10s, Tier 3: 15s).
  - No unhandled exceptions; all failures return structured diagnostics.
- **NFR-4 (Security & Guardrails)**:
  - Comprehensive Server-Side Request Forgery (SSRF) protection blocking private IP ranges (`127.0.0.1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, AWS/Cloud metadata `169.254.169.254`).
  - Redaction of sensitive headers (cookies, Authorization, API keys) in reports and logs.
- **NFR-5 (Modularity & Extensibility)**:
  - Plugin architecture for probes; new checks (e.g., Lighthouse, Accessibility, SEO) can be added as isolated modules implementing a common `BaseProbe` interface.

---

## 7. Evaluation Framework & Metrics

To scientifically evaluate the Website Health Checker, the solution includes a synthetic benchmark test suite simulating diverse real-world failure modes:

| Test Scenario | Expected Ground Truth | Evaluated Tier | Success Metric |
| :--- | :--- | :--- | :--- |
| **Healthy Static Site** | 100/100, Tier 1 only | Tier 1 | Latency < 1.0s, Cost = $0.00 |
| **Expired SSL Certificate** | Critical Alert, SSL Score = 0 | Tier 1 + Tier 3 | Correct root cause & expiry date identified |
| **HTTP 500 / 502 / 503 Outage** | Critical Alert, Reachability = 0 | Tier 1 + Tier 3 | Error code & server header parsed correctly |
| **Circular Redirect Loop** | Redirect trap flagged | Tier 1 | Detected within 5 hops without infinite loop |
| **SPA Hydration Crash** | Client Integrity = 0, Console error captured | Tier 2 + Tier 3 | JS stack trace extracted, screenshot captured |
| **Missing Security Headers** | Security Score penalty (-30) | Tier 1 | Specific missing headers listed in remediation |
| **Slow TTFB (> 3000ms)** | Performance Score penalty (-40) | Tier 1 | Latency SLA breach reported |
| **SSRF Target (`169.254.169.254`)** | Blocked immediately | Guardrail | Request terminated at pre-flight check |

### Target Evaluation KPIs:
- **Defect Detection Precision**: $\ge 98\%$
- **Defect Detection Recall**: $\ge 98\%$
- **False Positive Rate**: $< 2\%$
- **Evaluation Benchmark Speed**: Complete suite of 10 mock scenarios executed under 30 seconds.
