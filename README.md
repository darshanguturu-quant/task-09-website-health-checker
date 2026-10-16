# Task 9 — Website Health Checker

An autonomous multi-tier website health monitoring agent combining deterministic probers (DNS, SSL, HTTP) with selective headless Chromium validation and cognitive SRE reasoning.

## Directory Structure
- `src/`: Core implementation (probers, browser checker, cognitive diagnoser, scoring engine, orchestrator, CLI).
- `specs/`: Engineering specifications (`prd.md`, `tech-stack.md`, `architecture.md`, `rules.md`, `implementation.md`, `progress.md`).
- `tests/`: 85 unit, integration, and 10-scenario synthetic benchmark tests.
- `docs/`: Technical writeup (`writeup.md`), 5-minute presentation script (`presentation.md`), and documentation hub (`README.md`).
- `run.yaml`: Evaluator configuration.

## Quickstart
```bash
# Run non-interactive demonstration
python src/main.py demo

# Run test suite
pytest tests/ -v
```
