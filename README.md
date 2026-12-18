# BugAuditor — Local Model-Assisted Repository Bug-Auditor & Patch Verifier

A **local, model-assisted repository auditing prototype** built with **LangGraph**, **Dual-Model Gemini Routing**, **Tree-sitter**, **Coverage Spectrum Fault Localization (SBFL)**, **unidiff Anti-Cheating Gates**, and **Docker Sandbox Isolation**, paired with a **React + Vite + Tailwind CSS** dashboard.

> **Verification Guarantee:**  
> A candidate patch is labeled **verified** *only* when all 6 deterministic & model-reviewed gates pass:  
> 1. **Fail-First Reproduction** (`Before Patch: FAIL`)  
> 2. **After-Patch Execution** (`After Patch: PASS`)  
> 3. **Baseline Regression Suite** (`Existing Suite: PASS`)  
> 4. **Reverse Check** (`Reverse Check: FAIL` after reverting source patch)  
> 5. **Deterministic `unidiff` Anti-Cheating Gate** (no test edits, skips, linter suppressions, or bare `except: pass`)  
> 6. **Second-Model Diff Critic Review** (rejects symptom band-aids and missing sibling edge cases)

---

## System Architecture

```mermaid
flowchart LR
    U["GitHub URL / Local Repo + Branch / Commit"] --> S1

    subgraph S1["Stage 1: Map & Bootstrap"]
        direction TB
        PREP["GitPython Clone & History Stripper"] --> AST["Tree-sitter AST & Call-Graph Index + Ripgrep"]
        PREP --> TRIAGE["Ruff / Semgrep + Git Churn Ranker"]
        PREP --> BOOT["Auto-Bootstrapper (Docker + Baseline Health Check)"]
    end

    S1 --> S2

    subgraph S2["Stage 2: Audit & Reproduce"]
        direction TB
        SCOUT["Fast Scout Model (gemini-3.5-flash-lite): Select <=150-line Windows"] --> AUD["Bug-Auditor (gemini-3.8-flash): Hypothesis + test_audit_repro.py"]
        AUD --> GATE1{"Public Entry-Point & Fail-First Gate (Offline Docker)"}
    end

    GATE1 -- "Pass / Invalid (Discard False Positive)" --> S2
    GATE1 -- "Confirmed FAIL (exit=1)" --> S3

    subgraph S3["Stage 3: Localize & Patch"]
        direction TB
        SBFL["coverage.py SBFL Execution Tracer"] --> PATCH["Patch Synthesizer (gemini-3.8-flash) + Diff Deduplication"]
    end

    S3 --> S4

    subgraph S4["Stage 4: Verify & Judge (max_retries=3)"]
        direction TB
        UNI["unidiff Anti-Cheating Gate"] --> BIDIR["4-Step Bi-Directional Docker Check (--network none)"]
        BIDIR --> CRITIC["Second-Model Diff Critic (gemini-3.8-flash, temp=0)"]
    end

    CRITIC -- "Rejected (Retry < 3)" --> S3
    CRITIC -- "Approved" --> OUT["FastAPI SSE Stream -> React Dashboard (.patch & PR Summary)"]
```

### Stage-by-Stage Execution Walkthrough

1. **Stage 1 — Repo Map & Env Setup (`map_and_bootstrap`)**:
   - Clones remote Git URLs or snapshots local directories into an isolated workspace; if a historical `commit_hash` is provided, future commits, tags, and remotes are stripped so the agent cannot inspect future fixes.
   - Builds a SQLite-backed **Tree-sitter** AST symbol and call-graph index (`CodebaseIndex`), separating public entry points from private helpers.
   - Ranks target files by combining **Ruff** / **Semgrep** static findings with **GitPython** recent commit churn (`git log -n 20`).
   - Inspects `pyproject.toml`, `requirements.txt`, `package.json`, `Dockerfile`, and `.github/workflows/*.yml` to auto-install dependencies into an ephemeral Docker image (`bug-auditor-run:<id>`), then runs the baseline test suite with `--network none` to record pre-existing pass/fail counts.
2. **Stage 2 — Bug Hunting & Fail-First Proof (`audit_and_reproduce`)**:
   - The **Fast Scout Model** selects up to 6 bounded 150-line windows (`read_file_window`) and `ripgrep` queries around top-ranked targets.
   - The **Bug-Auditor Agent** formulates a bug hypothesis and writes `test_audit_repro.py` (optionally using `hypothesis` for edge-case fuzzing).
   - Enforces the **Public Entry-Point Gate** (rejects tests calling `_private` helpers) and runs `test_audit_repro.py` in `--network none` Docker—if it passes on unpatched code, it is discarded immediately as a false positive.
3. **Stage 3 — Root-Cause Localization & Patching (`localize_and_patch`)**:
   - Runs `coverage run -m pytest` on `test_audit_repro.py` vs. passing baseline tests to compute **Spectrum-Based Fault Localization (SBFL)**, highlighting lines executed exclusively during the failure plus stack trace frames.
   - The **Patch Synthesizer** generates exact search/replace edits converted deterministically into a `git diff`, checked against a SHA-256 **diff-deduplication** set to prevent infinite identical retries (`max_retries=3`).
4. **Stage 4 — Bi-Directional Verification & Critic (`verify_and_judge`)**:
   - **Deterministic `unidiff` Anti-Cheating Gate** rejects any patch touching test files, deleting files, adding `@pytest.mark.skip`, `# noqa`, `# type: ignore`, `@ts-ignore`, or bare `except: pass`.
   - **4-Step Bi-Directional Mutation Gate** inside `--network none` Docker:
     1. `Before Patch`: `test_audit_repro.py` -> **MUST FAIL**
     2. `After Patch`: `test_audit_repro.py` -> **MUST PASS**
     3. `Existing Suite`: full baseline suite -> **MUST PASS** (zero new regressions)
     4. `Reverse Check`: revert source patch keeping `test_audit_repro.py` -> **MUST FAIL**
   - **Second-Model Diff Critic** inspects the trace, test, and `git diff` to reject superficial symptom band-aids or missed sibling edge cases before streaming the verified bug card to the UI.

---

## 6 Core Engineering Challenges & Deterministic Solutions

| Failure Mode | Why Agents Fail | Deterministic Solution in This Repo |
| :--- | :--- | :--- |
| **1. Reward Hacking & Cheating Patches** | Agents delete tests, add `@pytest.mark.skip`, silence linters with `# noqa`, or wrap errors in `except: pass`. | `src/sandbox/verifier.py`: `unidiff` AST/pattern gate + 4-step **Bi-Directional Mutation Verification** (`Before: FAIL -> After: PASS -> Suite: PASS -> Reverse: FAIL`) + future-commit stripping. |
| **2. False-Positive "Imaginary" Bugs** | Agents scan blindly, hallucinate issues, or write unit tests against private `_helpers` with impossible inputs. | `src/analysis/static_scan.py` & `src/agent/graph.py`: Ranks files via **Ruff/Semgrep + Git churn**, enforces the **Public Entry-Point Gate**, and discards any hypothesis whose test passes on unmodified code. |
| **3. Context Window Overload** | Dumping multi-thousand-line files degrades reasoning and loses cross-file caller context. | `src/analysis/ast_mapper.py`: **Tree-sitter** SQLite AST/call-graph index (`CodebaseIndex`), `rg` wrapper (`search_code`), and `read_file_window` hard-capped at **150 lines** per call. |
| **4. Symptom Patching** | Agents add local `if x is None: return None` band-aids instead of fixing upstream root causes or sibling branches. | `src/sandbox/tracer.py` & `src/agent/prompts.py`: `coverage.py` **Spectrum-Based Fault Localization (SBFL)** feeds exclusive failing lines to the Patcher, followed by an independent **Second-Model Diff Critic**. |
| **5. Unfamiliar Repo Environments** | Target repositories fail on missing dependencies or pre-existing broken tests get blamed on the patch. | `src/sandbox/bootstrapper.py`: Parses `pyproject.toml`, `requirements.txt`, `package.json`, `Dockerfile`, and `.github/workflows/*.yml` to auto-install deps and snapshot a **Baseline Health Check**. |
| **6. Untrusted Code Security Risks** | Executing third-party repositories and model-generated tests can leak host secrets or exhaust host resources. | `docker/Sandbox.Dockerfile` & `src/sandbox/docker_runner.py`: Non-root `auditor` user (`uid=10001`), `--network none` (or `internal=True` service bridge) during tests, `cap_drop=["ALL"]`, `no-new-privileges`, `2GB` RAM cap, `45s` timeout, and `sanitize_sandbox_env` stripping `API_KEY`, `SECRET`, `SECRET_KEY`, `ACCESS_KEY`, `AUTH_TOKEN`, and `PRIVATE_KEY`. |

---

## Dual-Model LLM Router & Multi-Agent Architecture

Configured in `src/agent/models.py` and `.env`:

- **Fast Scout Model (`SCOUT_MODEL`, default `gemini-3.5-flash-lite`)**: Low-latency, cost-effective model used strictly for triage—selecting up to 6 bounded 150-line file windows and ripgrep search queries per target file.
- **Deep Reasoning Model (`REASONING_MODEL`, default `gemini-3.8-flash`)**: High-capability reasoning model dedicated to the three critical decision nodes:
  1. **Bug-Auditor Agent**: Synthesizes concrete bug hypotheses and Fail-First `pytest` / `hypothesis` reproduction tests against public entry points.
  2. **Patch Synthesizer Agent**: Consumes SBFL execution spectra + bounded source windows to emit exact search/replace edits converted deterministically to `git diff`.
  3. **Diff Critic Agent (Zero-Temperature Reviewer)**: Independently audits the candidate `git diff` against the execution trace to catch symptom band-aids and missing sibling edge cases.
- **LangGraph Finite State Machine (`src/agent/graph.py`)**: Explicit 4-node graph with conditional routing, `max_retries=3`, and SHA-256 diff deduplication (`normalize_diff_hash`) to guarantee termination without infinite loops.

---

## Advanced Production Hardening

Beyond the 6 baseline verification gates, the agent includes second-order hardening for real-world production repositories:

1. **Multi-Service & Stateful Test Dependencies (`src/sandbox/bootstrapper.py`, `src/sandbox/docker_runner.py`):**
   - Parses `docker-compose.yml` / `compose.yml` and `.github/workflows/*.yml` `services:` blocks to detect Postgres, Redis, MongoDB, MySQL, RabbitMQ, and similar backing services.
   - Spins up companion containers on an isolated internal-only Docker bridge network (`internal=True` — zero internet egress), waits for port/health readiness, injects internal hostnames (`PGHOST`, `DATABASE_URL`, `REDIS_URL`, `MONGODB_URI`, etc.), and tears down the network and containers automatically on audit completion.
2. **Flaky & Concurrency Bug Verification (`src/sandbox/verifier.py`, `docker/Sandbox.Dockerfile`):**
   - Uses `pytest-repeat` (`--count=5`) and stability checks for async/threading/timing bugs (`check_flakiness=True`): unpatched code must fail at least 1/5 runs, patched code must pass **5/5 consecutive runs**, and reverting the patch must fail at least 1/5 runs—surfacing a `Flaky/Concurrency Verified (5/5 runs)` badge in the dashboard.
3. **Semantic "Wrong Spec" Logic Auditing (`src/analysis/ast_mapper.py`, `src/agent/prompts.py`):**
   - Indexes docstrings, inline contract comments (`invariant`, `requires`, `ensures`, `authorize`), FastAPI/Flask route decorators/schemas, OpenAPI definitions, and matching `README.md` sections so the Bug-Auditor explicitly catches silent wrong-return-value and authorization flaws that do not raise exceptions.
4. **Indirect Prompt Injection & Secret Isolation (`src/agent/prompts.py`, `src/sandbox/docker_runner.py`):**
   - Neutralizes closing tags and wraps all untrusted repository code, docstrings, `git log` messages, READMEs, and terminal logs inside `<untrusted_repo_data>` XML boundaries, while `sanitize_sandbox_env` strips host secret variables matching `API_KEY`, `SECRET`, `SECRET_KEY`, `ACCESS_KEY`, `AUTH_TOKEN`, and `PRIVATE_KEY` (including `GOOGLE_API_KEY`, `GEMINI_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`) from sandbox environments.
5. **Sequential Cumulative Patching (`src/agent/graph.py`, `src/api/server.py`):**
   - Commits each verified & Critic-approved fix sequentially onto `audit-verified-branch`, refreshing the AST index and baseline suite before hunting subsequent bugs so multi-bug patches never collide, and exposes both per-bug `.patch` downloads and a combined `GET /api/audits/{id}/bundle.patch` endpoint.
6. **Global Token & Session Budget Tracker (`src/config.py`, `src/agent/models.py`, `src/api/server.py`, `frontend/`):**
   - Enforces `MAX_AUDIT_FILES=5` and `MAX_SESSION_TOKENS=150000` via a thread-safe `SessionTokenTracker` across Scout and Reasoning calls, streams live `token_usage` events over SSE to the header's **Live Token & Budget Meter**, and stops gracefully while preserving all bugs verified so far if the budget is reached.

---

## Complete Tech Stack

| Layer | Technologies |
| :--- | :--- |
| **Backend & Streaming** | Python 3.10 / 3.12+, FastAPI, Uvicorn, `sse-starlette` (Server-Sent Events), Pydantic v2 |
| **AI & Orchestration** | LangGraph (`StateGraph`), LangChain Core, `langchain-google-genai` (`gemini-3.5-flash-lite` & `gemini-3.8-flash`) |
| **Code Intelligence & Fuzzing** | `tree-sitter`, `tree-sitter-language-pack`, SQLite, `ripgrep` (`rg`), `GitPython`, `ruff`, `semgrep`, `hypothesis`, `coverage` |
| **Sandboxing & Verification** | Docker SDK (`docker`), non-root `Sandbox.Dockerfile` (`python:3.12-slim` + Node 20), `unidiff`, `git apply` |
| **Frontend Dashboard** | React 18, Vite 6, Tailwind CSS v4, Lucide Icons, native `EventSource` SSE client, `light-dark()` theme support |

---

## Project Folder Structure

```text
bug-auditor-agent/
├── docker/
│   └── Sandbox.Dockerfile         # Non-root (`auditor`) Python 3.12 + Node 20 sandbox image
├── src/
│   ├── config.py                  # Pydantic Settings loading `.env` (models, timeouts, limits)
│   ├── analysis/
│   │   ├── ast_mapper.py          # Tree-sitter AST/call-graph SQLite index, rg wrapper, 150-line window reader
│   │   ├── git_hotspots.py        # GitPython churn analyzer (`git log -n 20`) & historical commit stripper
│   │   └── static_scan.py         # Ruff + Semgrep triage combined with churn to rank target files
│   ├── sandbox/
│   │   ├── docker_runner.py       # Ephemeral Docker runner (`--network none`, 2GB RAM, 1 CPU, 60s timeout)
│   │   ├── bootstrapper.py        # Auto-detects manifests/CI workflows & captures baseline test health
│   │   ├── tracer.py              # `coverage.py` Spectrum-Based Fault Localization (SBFL)
│   │   └── verifier.py            # `unidiff` anti-cheat gate & 4-step bi-directional mutation verifier
│   ├── agent/
│   │   ├── models.py              # Dual-Model LLM Router (`SCOUT_MODEL` + `REASONING_MODEL`)
│   │   ├── prompts.py             # Pydantic schemas & system prompts for Scout, Auditor, Patcher, Critic
│   │   └── graph.py               # 4-stage LangGraph FSM with `max_retries=3` & diff deduplication
│   └── api/
│       └── server.py              # FastAPI endpoints, SSE live stream, `.patch` & PR summary exporters
├── frontend/
│   ├── index.html                 # Color-scheme FOUC prevention & semantic entry
│   ├── package.json               # React + Vite + Tailwind v4 + Lucide icons
│   ├── vite.config.js             # Dev server & `/api` proxy to FastAPI
│   └── src/
│       ├── App.jsx                # Main dashboard, SSE listener, input bar, theme toggle
│       ├── utils/diffParser.js    # Unified diff parser & syntax-token highlighter
│       └── components/
│           ├── PipelineStepper.jsx# Live 4-stage pipeline status tracker
│           ├── LogTerminal.jsx    # Collapsible live terminal log stream
│           ├── DiffViewer.jsx     # Side-by-side syntax-highlighted diff viewer
│           └── BugCard.jsx        # Proof timeline, SBFL trace, diff, repro test, `.patch` & PR export
├── tests/
│   ├── test_guardrails.py         # Deterministic tests for AST, churn, unidiff gate, SBFL, & bi-directional checks
│   └── test_api.py                # FastAPI health, audit lifecycle, and export endpoint tests
├── .env.example                   # Environment template
├── requirements.txt               # Python dependencies
├── start.sh                       # One-command Linux/macOS launcher
└── start.bat                      # One-command Windows launcher
```

---

## Quickstart Setup & Usage

### Prerequisites
- **Python 3.10+** (3.12+ recommended)
- **Node.js 20+** and `npm`
- **Docker with bridge networking / `iptables`** (Docker Desktop on Windows/macOS or `dockerd` on Linux) for full sandboxed audits. For local testing of **trusted repositories only**, you may set `ALLOW_LOCAL_SANDBOX_FALLBACK=true` in `.env` to run tests in temporary isolated directories via `subprocess`.
- **Git** (and optionally [`ripgrep`](https://github.com/BurntSushi/ripgrep) `rg` on PATH; pure-Python regex fallback is included if `rg` is absent on host)
- A **Google Gemini API Key** (`GOOGLE_API_KEY`)

### Clean-Install Tree-Sitter Smoke Test
After installing `requirements.txt`, verify `tree-sitter` and `tree-sitter-language-pack` compatibility locally:
```bash
python -m pytest tests/test_guardrails.py -k test_tree_sitter_index_smoke -v
```

### 1. Configure Environment
```bash
cp .env.example .env
```
Edit `.env` and set your `GOOGLE_API_KEY` (and optionally customize `SCOUT_MODEL` / `REASONING_MODEL`).

### 2. Launch Everything in One Command
- **Windows:**
  ```cmd
  start.bat
  ```
- **Linux / macOS:**
  ```bash
  chmod +x start.sh && ./start.sh
  ```

The startup script automatically creates `.venv`, installs Python and Node dependencies, builds `bug-auditor-sandbox:latest` from `docker/Sandbox.Dockerfile` (when Docker is running), and starts:
- **FastAPI Backend & SSE Server:** `http://127.0.0.1:8000`
- **React Dashboard:** `http://localhost:5173`

### 3. Run the Test Suite
```bash
# Windows
.venv\Scripts\python.exe -m pytest tests -v

# Linux / macOS
.venv/bin/python -m pytest tests -v
```
