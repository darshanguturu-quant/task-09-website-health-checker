# Implementation Plan & File-by-File Blueprint
## Task 9: Website Health Checker — Hybrid Tiered Agent

---

## 1. Target Directory & File Structure

```text
Multi-Agent Workflow Building/
├── problem.md                    # Official assignment reference & task descriptions
├── run.yaml                      # Exact evaluation setup and run commands
├── requirements.txt              # Production and test dependencies
├── specs/                        # Design specifications & development tracking
│   ├── prd.md                    # Product requirements document
│   ├── tech-stack.md             # Technology decisions and tradeoffs
│   ├── architecture.md           # System architecture and data flow
│   ├── rules.md                  # Development rules and constraints
│   ├── implementation.md         # This implementation blueprint
│   └── progress.md               # Milestones and progress tracker
├── src/                          # Application source code
│   ├── __init__.py
│   ├── main.py                   # CLI entrypoint and orchestrator
│   ├── config.py                 # Central configuration, timeouts, scoring weights
│   ├── models/                   # Pydantic domain models
│   │   ├── __init__.py
│   │   ├── probes.py             # Probe results, statuses, and telemetry schemas
│   │   └── report.py             # Composite HealthReport and diagnosis schemas
│   ├── guardrails/               # Security and input safety
│   │   ├── __init__.py
│   │   ├── ssrf.py               # IP resolution, private CIDR filtering, scheme check
│   │   └── sanitizer.py          # Header and secret redaction
│   ├── probers/                  # Tier 1: Fast async deterministic probers
│   │   ├── __init__.py
│   │   ├── base.py               # BaseProbe abstract class
│   │   ├── dns_probe.py          # Asynchronous DNS resolution prober
│   │   ├── ssl_probe.py          # SSL/TLS handshake and certificate prober
│   │   └── http_probe.py         # HTTP status, latency, headers, and SPA detector
│   ├── browser/                  # Tier 2: Selective Playwright browser engine
│   │   ├── __init__.py
│   │   └── checker.py            # Playwright headless runner, console & network listener
│   ├── agent/                    # Tier 3: Cognitive reasoning & anomaly analysis
│   │   ├── __init__.py
│   │   ├── claude_client.py      # claude -p CLI subprocess executor with fallback
│   │   ├── prompt_builder.py     # High-density incident context assembler
│   │   └── triage.py             # Dynamic escalation and policy logic
│   └── reporting/                # Tier 4: Evidence-based scoring and reporting
│       ├── __init__.py
│       ├── scoring.py            # 4-dimensional health score calculator (0-100)
│       ├── metrics.py            # Latency and token/compute cost accountant
│       └── exporter.py           # Dual-format exporter (JSON and Markdown)
├── tests/                        # Comprehensive test & evaluation suite
│   ├── __init__.py
│   ├── mock_server.py            # Local synthetic aiohttp web server for fault injection
│   ├── test_guardrails.py        # SSRF and URL validation tests
│   ├── test_probers.py           # Tier 1 DNS, SSL, and HTTP probe tests
│   ├── test_browser.py           # Tier 2 Playwright integration tests
│   ├── test_agent.py             # Tier 3 triage and claude -p client tests
│   ├── test_scoring.py           # Tier 4 score calculation and report export tests
│   └── test_e2e_evaluation.py    # Full-suite evaluation against 10 synthetic scenarios
└── docs/                         # Official submission documentation
    ├── writeup.md                # 2-page executive summary & architectural write-up
    └── presentation.md           # 5-minute presentation script & slide deck outline
```

---

## 2. Phase-by-Phase Development Roadmap

### Phase 1: Specifications & Design Alignment (Current Phase)
- **Goal**: Establish comprehensive architectural, technical, and operational consensus.
- **Deliverables**:
  - `specs/prd.md`
  - `specs/tech-stack.md`
  - `specs/architecture.md`
  - `specs/rules.md`
  - `specs/implementation.md`
  - `specs/progress.md`
- **Gate**: User review and approval of the proposed implementation plan before writing application code.

### Phase 2: Foundation, Models & Guardrails
- **Goal**: Create environment configuration, core domain schemas, and security guardrails.
- **Tasks**:
  1. Create `requirements.txt` and `run.yaml`.
  2. Implement `src/config.py` with configurable timeouts, weights, and flags.
  3. Implement `src/models/probes.py` and `src/models/report.py` using Pydantic v2.
  4. Implement `src/guardrails/ssrf.py` with strict RFC 1918, RFC 3927, loopback, and cloud metadata blocking.
  5. Implement `src/guardrails/sanitizer.py` for sensitive header masking.
  6. Add unit tests in `tests/test_guardrails.py`.

### Phase 3: Tier 1 Fast Deterministic Probing Engine
- **Goal**: Implement high-speed non-blocking asynchronous probes.
- **Tasks**:
  1. Implement `src/probers/base.py` defining common probe lifecycles.
  2. Implement `src/probers/dns_probe.py` using `dnspython` async resolver.
  3. Implement `src/probers/ssl_probe.py` using standard `ssl` and `cryptography`.
  4. Implement `src/probers/http_probe.py` using `aiohttp` for status, TTFB, latency, headers, and SPA detection.
  5. Build `tests/mock_server.py` supporting simulated HTTP endpoints (healthy, slow, 500 error, redirect loops).
  6. Unit test Tier 1 in `tests/test_probers.py`.

### Phase 4: Tier 2 Selective Browser Engine
- **Goal**: Implement dynamic Playwright browser verification triggered on demand.
- **Tasks**:
  1. Implement `src/browser/checker.py` using Playwright's async API.
  2. Setup listeners for console errors (`page.on('console')`), uncaught exceptions (`pageerror`), and failed network assets (`requestfailed`).
  3. Implement DOM hydration verification (checking if `#root` or `#app` rendered content).
  4. Implement automated screenshot capture on failure.
  5. Add unit and integration tests in `tests/test_browser.py`.

### Phase 5: Tier 3 Cognitive Reasoning Layer (`claude -p`)
- **Goal**: Implement targeted LLM-based root cause analysis and remediation.
- **Tasks**:
  1. Implement `src/agent/triage.py` defining escalation rules (when to invoke LLM).
  2. Implement `src/agent/prompt_builder.py` assembling compact, high-signal diagnostic payloads.
  3. Implement `src/agent/claude_client.py` executing `claude -p "<prompt>"` in a secure subprocess with timeout and deterministic fallback.
  4. Add unit tests and fallback assertions in `tests/test_agent.py`.

### Phase 6: Tier 4 Scoring & Reporting Engine
- **Goal**: Implement multi-dimensional scoring and dual-format report generation.
- **Tasks**:
  1. Implement `src/reporting/scoring.py` computing weighted sub-scores and composite health index.
  2. Implement `src/reporting/metrics.py` measuring latency per tier and estimating token/compute costs.
  3. Implement `src/reporting/exporter.py` generating structured `report.json` and human-friendly `report.md`.
  4. Unit test scoring formulas and outputs in `tests/test_scoring.py`.

### Phase 7: Orchestrator & CLI Interface
- **Goal**: Integrate all tiers into a unified CLI tool.
- **Tasks**:
  1. Implement `src/main.py` using `click` or `argparse` and `rich`.
  2. Support CLI flags: `--url`, `--output-dir`, `--tier` (1, 2, or 3), `--full-scan`, `--json`, `--allow-local-testing`.
  3. Render terminal progress indicators and colorful diagnostic summary tables.

### Phase 8: Comprehensive Evaluation Test Suite
- **Goal**: Implement the 10-scenario synthetic benchmark matrix to prove accuracy, latency, and cost efficiency.
- **Tasks**:
  1. Expand `tests/mock_server.py` to cover:
     - Scenario 1: Clean static website
     - Scenario 2: Clean dynamic SPA
     - Scenario 3: Expired SSL certificate
     - Scenario 4: HTTP 500 server error
     - Scenario 5: HTTP 502 bad gateway
     - Scenario 6: Circular redirect loop
     - Scenario 7: SPA client-side hydration crash
     - Scenario 8: Missing critical security headers
     - Scenario 9: High TTFB latency (> 2500ms)
     - Scenario 10: Malicious SSRF target attempt
  2. Implement `tests/test_e2e_evaluation.py` asserting precision, recall, latency, and cost across all 10 scenarios.

### Phase 9: Documentation, Presentation & Verification
- **Goal**: Complete submission artifacts and verify `run.yaml`.
- **Tasks**:
  1. Write `docs/writeup.md` (architecture, performance benchmarks, evaluation metrics, cost analysis).
  2. Write `docs/presentation.md` (5-minute presentation script and slide deck outline).
  3. Populate and test `run.yaml` in clean environment.
  4. Perform end-to-end dry-run verification.
