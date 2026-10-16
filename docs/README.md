# Website Health Checker — Documentation Hub

Welcome to the documentation suite for the **AIntropy Website Health Checker Agent** (Task 9).

## Quick Navigation

- **[Technical Architecture & Evaluation Write-Up](writeup.md)**: Full 2-page write-up detailing the 4-tier hybrid architecture, security guardrails, performance benchmarks, and cost analysis.
- **[5-Minute Presentation Script & Slide Outline](presentation.md)**: 3-slide presentation outline with word-for-word 5-minute speaking script.
- **[System Specifications & Architecture Blueprint](../specs/architecture.md)**: Complete engineering blueprints, state machine diagrams, and data contracts.
- **[Test Matrix & Progress](../specs/progress.md)**: Milestone tracking and test suite verification.

---

## Quickstart & Execution

### 1. Installation
```bash
pip install -r requirements.txt
python -m playwright install chromium
```

### 2. Run Autonomous Demonstration
Run the 3-scenario live demonstration showcasing Tier 1 fast path, Tier 2 browser hydration crash detection, and Tier 3 AI SRE cognitive diagnosis:
```bash
python src/main.py demo
```

### 3. Scan Any Website
```bash
python src/main.py scan https://example.com --output-dir reports
```

### 4. Run Test Suite
```bash
pytest --cov=src --cov-report=term-missing tests/
```
