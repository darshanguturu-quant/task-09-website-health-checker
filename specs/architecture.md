# System Architecture & Design
## Task 9: Website Health Checker — Hybrid Tiered Agent

---

## 1. High-Level Architecture Diagram

```mermaid
flowchart TD
    CLI["CLI / Entrypoint (main.py)"] --> InpGuard["Input & Security Guardrail (SSRF Protection)"]
    
    subgraph S1 ["Tier 1: Fast Async Deterministic Prober"]
        InpGuard --> DNSProbe["DNS Prober (dnspython)"]
        InpGuard --> SSLProbe["SSL/TLS Prober (ssl & cert)"]
        InpGuard --> HTTPProbe["HTTP & Headers Prober (aiohttp)"]
        DNSProbe --> T1Agg["Tier 1 Aggregator & Policy Gate"]
        SSLProbe --> T1Agg
        HTTPProbe --> T1Agg
    end
    
    T1Agg --> Decision1{"Escalate to Tier 2?<br/>(SPA / Errors / High Latency)"}
    
    subgraph S2 ["Tier 2: Selective Playwright Engine"]
        Decision1 -->|Yes| LaunchBW["Headless Chromium Launcher"]
        LaunchBW --> DOMCheck["DOM & SPA Hydration Check"]
        LaunchBW --> ConsoleCheck["JS Console & Error Listener"]
        LaunchBW --> NetCheck["Failed Network Request Interceptor"]
        LaunchBW --> ScreenShot["Visual Evidence Capture"]
        DOMCheck --> T2Agg["Tier 2 Aggregator"]
        ConsoleCheck --> T2Agg
        NetCheck --> T2Agg
        ScreenShot --> T2Agg
    end
    
    Decision1 -->|No| Decision2{"Anomalies or Score < 85?"}
    T2Agg --> Decision2
    
    subgraph S3 ["Tier 3: Cognitive Reasoning Engine"]
        Decision2 -->|Yes| PromptBuilder["Compact Incident Context Builder"]
        PromptBuilder --> ClaudeCLI["Subprocess: claude -p '<prompt>'"]
        ClaudeCLI --> ParseDiag["Structured Diagnosis & Remediation"]
    end
    
    Decision2 -->|No| T4Engine["Tier 4: Synthesis & Reporting Engine"]
    ParseDiag --> T4Engine
    
    subgraph S4 ["Tier 4: Evidence & Synthesis Engine"]
        T4Engine --> HealthScore["Health Score Calculator (0-100)"]
        T4Engine --> CostTimer["Cost & Latency Tracker"]
        HealthScore --> DualReport["Dual Format Exporter"]
        CostTimer --> DualReport
        DualReport --> JSONOut["report.json (Machine Readable)"]
        DualReport --> MDOut["report.md (Executive Summary)"]
    end
```

---

## 2. Detailed Component Breakdown

### 2.1 Input & Security Guardrails Layer (`src/guardrails/`)
- **SSRF Protection (`SSRFGuardrail`)**:
  - Resolves target hostnames to IP addresses prior to initiating requests.
  - Rejects connections targeting private, loopback, multicast, or cloud-metadata IP ranges:
    - IPv4: `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16` (AWS/GCP metadata), `0.0.0.0/8`.
    - IPv6: `::1`, `fc00::/7`, `fe80::/10`.
  - Permits localhost target only when `--allow-local-testing` flag is explicitly enabled during automated test suites.
- **Protocol Enforcer**:
  - Validates scheme (`http` or `https` only).
  - Sanitizes user input to prevent command/shell injection when passing parameters to subprocesses.
- **Header & Secret Sanitizer**:
  - Redacts sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`) from reports and telemetry logs.

### 2.2 Tier 1: Fast Asynchronous Deterministic Prober (`src/probers/`)
- **DNS Prober (`dns_probe.py`)**:
  - Queries `A`, `AAAA`, `CNAME`, `NS` records asynchronously using `dns.asyncresolver`.
  - Measures DNS resolution time in milliseconds.
  - Detects DNS configuration anomalies and server failures.
- **SSL/TLS Prober (`ssl_probe.py`)**:
  - Initiates raw TLS socket handshake using Python's `ssl` module.
  - Extracts certificate Subject, Issuer, Subject Alternative Names (SAN), and validity dates.
  - Computes remaining days to expiration:
    - Expiration < 0 days: `CRITICAL` (Expired).
    - Expiration < 7 days: `HIGH` (Expiring soon).
    - Expiration < 30 days: `MEDIUM` (Renewal recommended).
  - Verifies TLS version (warns if TLS 1.0 or 1.1 is active).
- **HTTP & Security Headers Prober (`http_probe.py`)**:
  - Executes non-blocking `GET` and `HEAD` requests using `aiohttp.ClientSession`.
  - Captures status code, response time (TTFB), total download latency, content length, and redirect hop count.
  - Evaluates security headers based on OWASP recommendations:
    - `Strict-Transport-Security` (HSTS)
    - `Content-Security-Policy` (CSP)
    - `X-Frame-Options`
    - `X-Content-Type-Options`
    - `Referrer-Policy`
  - Scans response body for Single Page Application (SPA) markers (`<div id="root">`, `<div id="app">`, `<script type="module">`).

### 2.3 Tier 2: Selective Playwright Browser Engine (`src/browser/`)
- **Escalation Gate**:
  - Evaluates whether to launch the browser based on Tier 1 results:
    - SPA detected (`spa_detected == True`)
    - HTTP status abnormal (`status_code >= 400` or redirect count > 3)
    - High TTFB (> 2000ms)
    - Explicit CLI flag `--browser` or `--full-scan`
- **Headless Browser Controller (`browser_checker.py`)**:
  - Spawns asynchronous Chromium in headless mode with sandboxing.
  - Sets viewport (1280x800) and user-agent string.
  - Hooks into page event listeners:
    - `page.on("console")`: Records `error` and `warning` level logs.
    - `page.on("pageerror")`: Captures uncaught exceptions and full stack traces.
    - `page.on("requestfailed")`: Captures failed network requests (URLs, status, failure text).
  - Waits for network idle (`networkidle`, max timeout 8s) to verify hydration.
  - Checks if the root container is empty (DOM hydration failure).
  - Captures full-page visual screenshot (`screenshot.png`) upon any detected failure.

### 2.4 Tier 3: Cognitive Reasoning & Anomaly Analyzer (`src/agent/`)
- **Triage Gate**:
  - Evaluates whether LLM reasoning is necessary:
    - Skipped if all Tier 1 and Tier 2 checks pass with 100/100 score.
    - Triggered if any critical/high anomaly exists or composite health score < 85.
- **Incident Context Builder (`prompt_builder.py`)**:
  - Assembles a compact, high-signal JSON payload containing:
    - Target URL & timestamp
    - Failed check names and raw error messages
    - Console errors & failed network URLs
    - HTTP status and header discrepancies
- **Claude CLI Subprocess Wrapper (`claude_client.py`)**:
  - Executes `claude -p "<compact_prompt>"` asynchronously via `asyncio.create_subprocess_exec`.
  - Passes instructions demanding strict JSON output containing:
    - `root_cause`: Concise explanation of why the failure occurred.
    - `incident_category`: Standardized category.
    - `severity`: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`.
    - `impact`: Assessment of user/business impact.
    - `remediation_steps`: Ordered list of concrete, actionable fixes.
  - Falls back to rule-based deterministic diagnosis if `claude -p` is unavailable or times out.

### 2.5 Tier 4: Evidence-Based Synthesis & Reporting (`src/reporting/`)
- **Scoring Engine (`scoring.py`)**:
  - Calculates four sub-scores (0–100):
    1. **Reachability Score ($S_{\text{reach}}$)**: DNS resolution + HTTP 200 status + redirect integrity.
    2. **Security Score ($S_{\text{sec}}$)**: SSL certificate validity + security header presence.
    3. **Performance Score ($S_{\text{perf}}$)**: TTFB latency (<300ms = 100, >2000ms = 0).
    4. **Client Integrity Score ($S_{\text{client}}$)**: Clean console + successful DOM hydration + zero failed critical assets.
  - Composite Health Score:
    $$\text{Health Score} = 0.30 \times S_{\text{reach}} + 0.25 \times S_{\text{sec}} + 0.20 \times S_{\text{perf}} + 0.25 \times S_{\text{client}}$$
- **Cost & Latency Tracker (`metrics.py`)**:
  - Records execution time for each tier.
  - Calculates estimated LLM token usage and cost ($0.00 for fast path, ~\$0.003 for Claude Sonnet anomaly calls).
- **Dual Exporter (`exporter.py`)**:
  - Generates `report.json` conforming to the Pydantic `HealthReport` schema.
  - Generates `report.md` with visual score badges, markdown tables, diagnostic notes, and remediation steps.

---

## 3. Data Models & Schemas

```python
class ProbeStatus(str, Enum):
    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"
    SKIPPED = "SKIPPED"

class DNSResult(BaseModel):
    resolved_ips: list[str]
    latency_ms: float
    status: ProbeStatus
    error: str | None = None

class SSLResult(BaseModel):
    issuer: str | None
    days_until_expiration: int | None
    is_valid: bool
    status: ProbeStatus
    error: str | None = None

class HTTPResult(BaseModel):
    status_code: int
    ttfb_ms: float
    total_latency_ms: float
    redirect_hops: int
    security_headers: dict[str, bool]
    is_spa: bool
    status: ProbeStatus

class BrowserResult(BaseModel):
    executed: bool
    console_errors: list[str] = Field(default_factory=list)
    failed_requests: list[str] = Field(default_factory=list)
    dom_hydrated: bool = True
    screenshot_path: str | None = None
    status: ProbeStatus = ProbeStatus.SKIPPED

class LLMDiagnosis(BaseModel):
    root_cause: str
    incident_category: str
    severity: str
    remediation_steps: list[str]

class HealthReport(BaseModel):
    target_url: str
    timestamp: str
    overall_score: float
    status_tier: str  # HEALTHY, DEGRADED, CRITICAL
    sub_scores: dict[str, float]
    dns: DNSResult
    ssl: SSLResult
    http: HTTPResult
    browser: BrowserResult
    diagnosis: LLMDiagnosis | None = None
    total_duration_ms: float
    estimated_cost_usd: float
```

---

## 4. Failure Modes, Timeouts & Circuit Breakers

| Failure Mode | Detection Point | Handling & Fallback Behavior |
| :--- | :--- | :--- |
| **Target DNS NXDOMAIN** | Tier 1 (DNS Probe) | Returns status `FAIL`, skips HTTP & Browser probes immediately, initiates LLM diagnosis for DNS configuration. |
| **Connection Refused / Port Unreachable** | Tier 1 (HTTP Probe) | Caught by `aiohttp.ClientConnectorError`, marks reachability 0, skips Browser probe, routes to LLM. |
| **Playwright Crash / Binary Missing** | Tier 2 (Browser) | Logs warning, marks `browser.status = SKIPPED`, flags fallback note in report, does not crash process. |
| **Claude CLI Missing / `claude -p` Failure** | Tier 3 (Reasoning) | Subprocess timeout (15s) or non-zero exit code triggers deterministic rule-based diagnosis fallback. |
| **Malformed / Invalid URL** | Guardrail | Immediate validation error with clear usage feedback, exit code 1. |
