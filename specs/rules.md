# Engineering Rules & Development Standards
## Task 9: Website Health Checker — Hybrid Tiered Agent

---

## 1. Assignment Constraints & Official Requirements

1. **Repository Layout Compliance**:
   - All executable application code must reside strictly under `src/`.
   - All written documentation, architecture summaries, and write-ups must reside under `docs/`.
   - `run.yaml` must be maintained at the repository root and contain the exact, non-interactive, idempotent commands for setup and execution.
2. **LLM Key & Execution Constraint**:
   - `CLAUDE_KEY` must be treated as usable through `claude -p`; it is not an Anthropic direct API key.
   - Any LLM invocation code must wrap the `claude -p` CLI command with proper subprocess execution, timeout guards, and deterministic fallbacks.
3. **Submission & Grading Requirements**:
   - Install the **AIntropy Grader Bot** GitHub App (`https://github.com/apps/aintropy-grader-bot`) on the private submission fork.
   - Ensure all work is pushed to the default branch within the 48-hour window.
   - Prepare a 2-page / 3-slide summary write-up and a 5-minute presentation outline in `docs/`.

---

## 2. Architectural & Code Quality Rules

1. **Modern Python Standards**:
   - Target Python `>= 3.11`.
   - Use `from __future__ import annotations` and enforce strict type hints on every function, method, and module boundary.
   - Zero tolerance for untyped `dict` data pipelines; use Pydantic `BaseModel` for all inter-tier communication.
2. **Tiered Execution Discipline**:
   - **Tier 1 (Fast Path)** must never trigger external LLM calls or spawn heavy browser processes. It must remain pure, non-blocking asynchronous Python.
   - **Tier 2 (Browser Path)** is strictly conditional; it must only launch when triggered by SPA signatures, errors, high latency, or explicit CLI request.
   - **Tier 3 (Cognitive Path)** is strictly gated; zero LLM tokens may be spent on a target that passes Tier 1 and Tier 2 with a clean score.
3. **Security & Guardrail Standards**:
   - **SSRF Prevention**: All target domains must resolve and pass CIDR checks against loopback (`127.0.0.0/8`), private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), and cloud metadata (`169.254.169.254`) before any socket connection is opened.
   - **Subprocess Safety**: Arguments passed to `claude -p` must be passed via argument vectors (`sys.argv` arrays), never concatenated into shell strings (`shell=False`), to prevent command injection.
   - **Data Redaction**: Sensitive authorization headers, cookies, and tokens must be stripped before emitting JSON or Markdown reports.
4. **Resilience & Timeout Policies**:
   - Every network socket, HTTP call, and browser navigation must have an explicit timeout:
     - DNS lookup: 3 seconds.
     - HTTP socket & download: 5 seconds.
     - Playwright page load & hydration: 8 seconds.
     - LLM CLI execution: 15 seconds.
   - No crash on target failure: If a website is down, unreachable, or returns a 500 error, the agent must treat this as a diagnostic finding, not an unhandled program crash.

---

## 3. Testing & Evaluation Rules

1. **Offline Testability**:
   - The test suite must not depend on the live public internet to pass CI.
   - Use `tests/mock_server.py` (`aiohttp.web`) to simulate healthy and anomalous websites (expired SSL, 500 server error, redirect loop, hydration failure).
2. **Evaluation Metrics**:
   - Tests must assert precision and recall for defect detection across the mock test matrix.
   - Measure and report execution latency and token spend for both fast-path and full-escalation scenarios.
3. **Coverage Standard**:
   - Maintain $\ge 85\%$ test coverage across `src/` modules.
