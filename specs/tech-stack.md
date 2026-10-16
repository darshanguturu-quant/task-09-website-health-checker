# Technology Stack & Technical Decisions
## Task 9: Website Health Checker — Hybrid Tiered Agent

---

## 1. Core Stack Overview

| Category | Chosen Technology | Version / Spec | Primary Rationale |
| :--- | :--- | :--- | :--- |
| **Language & Runtime** | Python | `>= 3.11` | High-performance asynchronous event loop (`asyncio`), robust AI/ML ecosystem, widespread deployment compatibility. |
| **Async HTTP Client** | `aiohttp` | `>= 3.9` | Ultra-fast non-blocking HTTP requests, connection pooling, raw header inspection, granular timeout management. |
| **DNS Resolution** | `dnspython` | `>= 2.6` | Direct low-level query of `A`, `AAAA`, `CNAME`, `MX`, and `NS` records with precise DNS latency measurements. |
| **SSL/TLS Inspection** | `cryptography` + standard `ssl` | `>= 42.0` | Deep certificate chain verification, SAN parsing, cipher suite analysis, and expiration calculations without external dependencies. |
| **Browser Automation** | `playwright` (Python async) | `>= 1.42` | Modern, reliable headless Chromium driver with first-class async API, network interception, and console log capture. |
| **Reasoning Engine (LLM)** | Claude CLI (`claude -p`) / Direct Fallback | Claude 3.5 Sonnet / Anthropic API | Mandated by assignment (`CLAUDE_KEY` accessed via `claude -p`); handles anomaly diagnosis and remediation generation. |
| **Data Validation & Schemas**| `pydantic` | `v2.x` | Strict type validation, rapid serialization/deserialization, self-documenting JSON schemas, and immutable data structures. |
| **CLI & Terminal Output** | `click` + `rich` | Latest | Professional CLI interface with flags, formatted colorized progress bars, diagnostic tables, and clean exit codes. |
| **Testing & Benchmark Mocking**| `pytest` + `pytest-asyncio` + `aiohttp.web` | Latest | Unit testing, integration testing, and local synthetic server mocking for fault injection (SSL, 500, SPA crashes). |

---

## 2. Component-by-Component Architectural Decisions

### 2.1 Async HTTP & Network Layer: `aiohttp` vs `httpx` vs `requests`
- **Decision**: `aiohttp` (supported by `dnspython` and `ssl`).
- **Rationale**:
  - `requests` is strictly synchronous and blocks threads, creating severe concurrency bottlenecks when probing multiple targets or assets.
  - While `httpx` offers both sync and async APIs, `aiohttp` provides lower-level socket control, faster connection pooling under high concurrency, and superior raw byte and redirect hop inspection.
  - Zero-overhead streaming allows inspection of response headers before deciding whether to read the full body, optimizing execution speed and memory footprint.

### 2.2 Browser Engine: `playwright` vs `selenium` vs `puppeteer`
- **Decision**: `playwright` (Python async with Chromium headless).
- **Rationale**:
  - `selenium` requires external browser driver binaries (chromedriver), lacks native asynchronous Python bindings, and suffers from flakiness and high launch overhead.
  - `playwright` bundles lightweight browser binaries, starts up in < 500ms, natively exposes CDP (Chrome DevTools Protocol) event streams for console errors and failed network requests, and supports full-page screenshot capture out-of-the-box.
  - Python async integration matches the `asyncio` event loop of the rest of the application.

### 2.3 Reasoning Layer: `claude -p` CLI with Provider Abstraction
- **Decision**: Modular `LLMClient` adapter wrapping `claude -p`, with pluggable direct API fallback.
- **Rationale**:
  - Requirement specification: *"Assume CLAUDE_KEY is usable through `claude -p`; it is not an Anthropic API key."*
  - The agent invokes a subprocess calling `claude -p "<prompt>"` in non-interactive mode.
  - To ensure modularity and ease of evaluation/testing, the architecture defines an abstract interface `BaseReasoningAgent` with:
    1. `ClaudeCLIReasoningAgent` (production primary using `claude -p`).
    2. `MockReasoningAgent` (fast, deterministic mock responses for CI/CD, offline benchmarks, and automated grading).
    3. `DirectAPIReasoningAgent` (standard Anthropic/OpenAI SDK fallback if API key is provided).

### 2.4 Data Models & Validation: `pydantic` v2
- **Decision**: Strongly-typed immutable models for all probe results, metrics, and reports.
- **Rationale**:
  - Eliminates untyped dictionaries and runtime `KeyError` bugs.
  - Automatically exports schemas to JSON Schema for integration with external dashboards and CI/CD pipelines.
  - Guarantees that every tier receives sanitized, validated input and produces strictly validated output.

---

## 3. Dependency Footprint & Installation Strategy

### `requirements.txt`
```text
aiohttp>=3.9.0
dnspython>=2.6.0
cryptography>=42.0.0
playwright>=1.42.0
pydantic>=2.6.0
pydantic-settings>=2.2.0
click>=8.1.0
rich>=13.7.0
jinja2>=3.1.0
pyyaml>=6.0.1
pytest>=8.0.0
pytest-asyncio>=0.23.0
pytest-cov>=4.1.0
```

### Installation & Runtime Commands in `run.yaml`
```yaml
setup_commands:
  - "pip install -r requirements.txt"
  - "python -m playwright install chromium"

run_commands:
  - "python src/main.py --help"
  - "python src/main.py --url https://example.com --output-dir reports"

test_commands:
  - "pytest tests/ -v"
```

---

## 4. Key Performance & Cost Optimization Rationale

1. **Selective Browser Invocation (Tier 2 Gate)**:
   - Headless browser launch costs ~400–800ms and ~100MB RAM.
   - 80% of healthy corporate websites and APIs can be fully validated via Tier 1 in < 500ms.
   - The agent inspects HTML response headers and body triggers (e.g. `window.__INITIAL_STATE__`, `<div id="root">`, redirect chains, error codes) before deciding whether to spin up Playwright.
2. **Selective LLM Token Budgeting (Tier 3 Gate)**:
   - LLM calls take 1.5–3.5s and consume tokens.
   - If Tier 1 and Tier 2 return 100% pass without anomalies, Tier 3 is **skipped entirely**.
   - When triggered, prompt context is compacted into a structured, high-density incident card (< 1,000 tokens), preventing context bloating and runaway costs.
3. **Local Mock Evaluation Server**:
   - `tests/mock_server.py` creates a multi-endpoint aiohttp server simulating 10 distinct website conditions (healthy, SSL expired, 500 server error, redirect loop, slow TTFB, broken SPA script, SSRF attack).
   - This allows instant, reproducible, 100% offline evaluation without external network dependencies or token costs.
