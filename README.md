# Multi-Agent LLM System for Security-Oriented Automated Code Review

> **Project Stage I (~40–45% Complete)** — Department of Electronics & Computer Engineering, Pune Institute of Computer Technology (PICT), A.Y. 2026–27.

A local, reproducible multi-agent pipeline for security-oriented automated review of Python code. It pairs deterministic static analysis (**Bandit**) with a local LLM (**Qwen2.5-Coder** via **Ollama**) orchestrated through **LangGraph** to filter false positives with explanations and propose human-reviewed remediation patches.

---

## Architecture

```text
Python File / Directory
        │
        ▼
┌───────────────────┐
│  1. ScannerAgent  │  Bandit (Python SAST, optional Semgrep)
└─────────┬─────────┘
          │ NormalizedFinding[]
          ▼
┌───────────────────┐
│  2. TriageAgent   │  Ollama (qwen2.5-coder) + JSON schema validation + retries
└─────────┬─────────┘
          │
          ├──► FALSE POSITIVE / UNCLASSIFIED ──► Listed separately in CLI report
          │
          ▼ (Confirmed TRUE POSITIVE only)
┌───────────────────┐
│ 3. FixSuggestion  │  Proposes minimal patch & unified diff (never auto-applied)
└─────────┬─────────┘
          │
          ▼
┌───────────────────┐
│   Rich CLI Report │  Severity-ordered summary for human review
└───────────────────┘
```

### Safety Design
- Submitted Python files are **never executed**.
- Bandit is invoked via explicit argument lists (no shell interpolation).
- Suggested fixes are **never applied automatically** — all patches require human review.
- Inference stays **100% local** via Ollama (`http://localhost:11434`).

---

## Project Status (Stage I Milestone)

| Component | Status | Notes |
|---|---|---|
| Configuration & Schemas (`app/config.py`, `app/models/schemas.py`) | Completed | Pydantic v2 settings, `NormalizedFinding`, `TriageResult` (`TP`/`FP`/`UNCLASSIFIED`), `FixSuggestion`, `ReviewResult` |
| Static Scanners (`app/services/bandit.py`, `app/services/semgrep.py`, `app/agents/scanner.py`) | Completed | Bandit JSON execution and finding normalization (Semgrep adapter kept optional) |
| Local LLM Client (`app/services/ollama.py`) | Completed | Health checks, model listing, timeout handling, structured JSON parsing |
| Code Context Utility (`app/utils/code_context.py`) | Completed | Safe line-window context extraction around flagged lines |
| Triage Agent (`app/agents/triage.py`) | Completed (Core) | Structured verdict, bounded retries, `UNCLASSIFIED` fallback |
| Fix Suggestion Agent (`app/agents/fix_suggestion.py`) | Completed (Core) | Prompting and local `difflib` unified diff generation |
| LangGraph Workflow (`app/workflow.py`) | Completed (Core) | `ReviewGraph` (`scan -> triage -> fix`) with conditional routing |
| CLI Runner (`main.py`, `app/cli.py`) | Basic CLI Ready | Supports `--check`, `--scan-only`, and severity-ordered Rich report |
| Unit Tests (`tests/`) | Unit Tests Added | Offline tests with mocked Bandit/Ollama; live evaluation pending |
| Evaluation & Benchmarks | Pending (Stage II) | Labelled Python dataset + precision/recall/F1 comparison scripts |
| Optional FastAPI Backend | Pending (Stage II) | API endpoints for external/CI integration |

---

## Repository Structure

```text
.
├── app/
│   ├── __init__.py
│   ├── cli.py                  # Rich CLI runner & severity-ordered report
│   ├── config.py               # Pydantic settings (.env)
│   ├── workflow.py             # LangGraph ReviewGraph orchestrator
│   ├── agents/
│   │   ├── fix_suggestion.py   # Remediation & unified diff agent
│   │   ├── scanner.py          # Static analysis coordinator
│   │   └── triage.py           # LLM false-positive triage agent with retries
│   ├── models/
│   │   └── schemas.py          # NormalizedFinding, TriageResult, FixSuggestion, ReviewResult
│   ├── services/
│   │   ├── bandit.py           # Bandit CLI wrapper & normalizer
│   │   ├── ollama.py           # Local Ollama HTTP REST client
│   │   └── semgrep.py          # Optional Semgrep wrapper
│   └── utils/
│       └── code_context.py     # Surrounding source code extractor
├── samples/
│   └── vulnerable_demo.py      # Intentional test patterns (never execute)
├── tests/
│   ├── test_bandit_service.py
│   ├── test_code_context.py
│   ├── test_triage_agent.py
│   └── test_workflow.py
├── main.py                     # CLI entry point
├── requirements.txt
├── .env.example
└── .gitignore
```

---

## Installation & Setup

### 1. Prerequisites
- **Python 3.11 or 3.12** (recommended on Windows for prebuilt `pydantic-core` / `langgraph` wheels).
- **Ollama** installed locally: https://ollama.com/download
- **Git** (for cloning / pushing to GitHub).

> **Windows Note on Semgrep:** `requirements.txt` declares `semgrep>=1.60.0`, which is optional and not used in the Stage I Python-only Bandit pipeline. Semgrep CLI does not natively run on Windows without WSL2, so if `pip install -r requirements.txt` fails on `semgrep`, install the Stage I dependencies directly as shown below.

### 2. Create Virtual Environment & Install Python Dependencies

```powershell
cd path\to\your\project-folder
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Core Stage I dependencies (works natively on Windows, Linux, macOS):
pip install "langgraph>=0.2.0" "pydantic>=2.7.0" "pydantic-settings>=2.2.0" "httpx>=0.27.0" "bandit>=1.7.8" "rich>=13.7.0" "pytest>=8.0.0" "fastapi>=0.110.0" "uvicorn>=0.28.0"
```

*(On Linux/macOS/WSL2, you can install everything at once with `pip install -r requirements.txt`.)*

### 3. Install Ollama & Pull the Local Model

```powershell
# Start Ollama (if not already running as a desktop service)
ollama serve

# Pull Qwen2.5-Coder
ollama pull qwen2.5-coder
```

### 4. Configure Environment Variables

```powershell
copy .env.example .env
```

Default settings in `.env.example`:
- `OLLAMA_BASE_URL=http://localhost:11434`
- `OLLAMA_MODEL=qwen2.5-coder`
- `OLLAMA_TIMEOUT_SECONDS=60.0`
- `TRIAGE_MAX_RETRIES=2`

---

## Usage

### Check Local Environment (Bandit + Ollama)
```powershell
python main.py --check
```

### Static Scan Only (No Ollama Required)
```powershell
python main.py samples/vulnerable_demo.py --scan-only
```

### Full Multi-Agent Review (Bandit + Triage + Fix Suggestions)
```powershell
python main.py samples/vulnerable_demo.py
```

### Run Offline Unit Tests
```powershell
pytest -v
```
