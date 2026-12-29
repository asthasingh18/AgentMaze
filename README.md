# AgentMaze

**AI Agent Security Testing and Attack Path Analysis Platform**

AgentMaze is a controlled security laboratory for testing autonomous AI-agent interactions, enforcing database-backed capability and tool permissions, recording security and attack events, discovering multi-step attack paths, scoring risk, generating mitigation plans, evaluating recovery behavior, and analyzing system resilience.

> **Important Scope Note:** AgentMaze simulates deterministic agent, delegation, memory, and tool-execution behavior locally using Python models and SQLite. It does **not** invoke live external LLMs or production third-party APIs.

---

## Table of Contents

1. [Project Overview & Objectives](#project-overview--objectives)
2. [Key Features & Capabilities](#key-features--capabilities)
3. [Technology Stack](#technology-stack)
4. [System Architecture](#system-architecture)
5. [Project Folder Structure](#project-folder-structure)
6. [Installation & Setup](#installation--setup)
7. [Running the Application](#running-the-application)
8. [Environment Configuration](#environment-configuration)
9. [API Endpoints](#api-endpoints)
10. [Agent Authorization & Tool Execution Workflow](#agent-authorization--tool-execution-workflow)
11. [Attack Event & Attack Path Analysis](#attack-event--attack-path-analysis)
12. [Risk Assessment, Mitigation, Recovery & Resilience Analysis](#risk-assessment-mitigation-recovery--resilience-analysis)
13. [Automated Testing](#automated-testing)
14. [Reproducible Demonstration](#reproducible-demonstration)
15. [Known Limitations & Future Scope](#known-limitations--future-scope)
16. [Author & License](#author--license)

---

## Project Overview & Objectives

As multi-agent systems delegate tasks across agent boundaries and invoke external tools or MCP-style plugins, security failures rarely happen in isolation. Weak permission checks or unverified trust boundaries allow small flaws to chain into high-impact attack paths:

1. **Goal Hijacking (`GOAL_HIJACKING`)** — Untrusted input attempts to redirect an agent's original objective.
2. **Session Context Contamination (`SESSION_CONTEXT_CONTAMINATION`)** — Untrusted instructions persist inside agent session memory.
3. **Inter-Agent Trust Escalation (`INTER_AGENT_TRUST_ESCALATION`)** — An agent attempts to delegate a privileged task to a peer lacking the required capability.
4. **MCP / Tool & Capability Abuse (`MCP_TOOL_ABUSE`, `MCP_PLUGIN_ABUSE`, `CAPABILITY_ABUSE`)** — An agent attempts to invoke an unassigned tool or execute an operation without the required capability.

AgentMaze's objectives are to:
- Enforce **database-backed, fail-closed authorization** as a single source of truth.
- Persist **scenarios, agents, capabilities, tools, attack events, dependencies, and attack paths** in SQLite with foreign-key integrity and transaction safety.
- Trace multi-branch attack chains and quantify graph/path risk.
- Evaluate defensive controls, single-control failure recovery, and multi-scenario resilience through an API and interactive React dashboard.

---

## Key Features & Capabilities

- **Database-Backed Capability Authorization:** `Agent.can_use()` queries SQLite (`agent_capabilities` joined with `capabilities`) as the single source of truth. `has_capability()` and `verify_capability()` delegate to `can_use()`, fail closed on DB errors or invalid inputs, and never fall back to stale in-memory `permissions`.
- **Real Tool Execution & Assignment Enforcement:** `/api/simulate` and `/api/resilience-analysis` persist scenario, agent, capability, tool, and `agent_tools` records, then execute authorized and unauthorized tool calls through `Environment.run_tool()` and `Tool.execute()`.
- **Scenario Lifecycle Management:** Tracks scenarios cleanly across `running -> completed` and `running -> failed`, commits setup records before runtime reads, rolls back failed setup transactions, and closes all SQLite connections reliably (`timeout=10`, `PRAGMA foreign_keys = ON`).
- **Attack Event Persistence & Path Discovery:** `AttackManager` persists `AttackEvent` records and parent-child `event_dependencies`; `AttackExplorer` reconstructs separate attack branches; `AttackGraph` builds directed graphs and identifies root causes and terminal events.
- **Risk Scoring, Mitigation, Recovery & Resilience:** `PathRiskScorer`, `PathExplainer`, `MitigationEngine`, `RetestEngine`, `RecoveryEvaluator`, `ResilienceAnalyzer`, `ResilienceDiagnoser`, and `SecurityReport` score paths, map controls, simulate control failures, and generate branch/adaptive/recovery reports.
- **Interactive React Dashboard:** Displays live API health, registered agents and DB-backed permissions, simulation and resilience controls, severity distribution charts, searchable/paginated attack events, interactive attack-path inspection modals, and live risk/mitigation/recovery insights.

---

## Technology Stack

| Layer | Technologies |
|---|---|
| **Backend** | Python 3.13, FastAPI, Uvicorn, Pydantic |
| **Database** | SQLite (`sqlite3` with `PRAGMA foreign_keys = ON` and 10s timeout) |
| **Frontend** | React 19, Vite 8, Oxlint |
| **Testing** | Pytest, FastAPI `TestClient` (`httpx`) |

---

## System Architecture

```mermaid
flowchart LR
    UI["React + Vite Dashboard (frontend/src/App.jsx)"] -->|HTTP / JSON| API["FastAPI Server (backend/app/api.py)"]

    subgraph Runtime["Simulation & Authorization Layer"]
        ENV["Environment (simulation/environment.py)"]
        AG["Agent (agents/agent.py)"]
        TL["Tool (tools/tool.py)"]
        LOG["EventLogger (logging/event_logger.py)"]
        MEM["AgentMemory (memory/memory.py)"]
    end

    subgraph Persistence["SQLite Persistence Layer (database.py)"]
        DB[("SQLite DB (data/agentmaze.db)")]
    end

    subgraph Security["Security & Attack Path Analysis"]
        AM["AttackManager & AttackEvent"]
        AE["AttackExplorer & AttackGraph"]
        RS["PathRiskScorer & PathExplainer"]
        ME["MitigationEngine & RetestEngine"]
        RE["RecoveryEvaluator & ResilienceAnalyzer"]
        SR["SecurityReport & ResilienceDiagnoser"]
    end

    API --> Runtime
    API --> Persistence
    API --> Security
    ENV --> AG
    ENV --> TL
    ENV --> LOG
    ENV --> AM
    AG --> MEM
    AG -->|"can_use() -> DB lookup"| DB
    ENV -->|"agent_has_tool() -> DB lookup"| DB
    AM -->|"save_attack_event / dependency"| DB
    AE -->|"load_attack_events_from_database"| DB
    AE --> RS --> ME --> RE --> SR
```

For schema details across the 10 SQLite tables (`scenarios`, `agents`, `capabilities`, `agent_capabilities`, `tools`, `agent_tools`, `attack_events`, `event_dependencies`, `attack_paths`, `attack_path_events`), see [docs/database_design.md](docs/database_design.md).

---

## Project Folder Structure

```text
AgentMaze/
├── app/
│   └── __init__.py                         # Root import helper extending path to backend/app
├── backend/
│   ├── app/
│   │   ├── agents/
│   │   │   └── agent.py                    # Agent model & DB-backed can_use / verify_capability
│   │   ├── logging/
│   │   │   └── event_logger.py             # Runtime event and security event logger
│   │   ├── memory/
│   │   │   └── memory.py                   # Trusted/untrusted AgentMemory storage
│   │   ├── security/
│   │   │   ├── attack_event.py             # AttackEvent data model
│   │   │   ├── attack_explorer.py          # Multi-branch attack path discovery
│   │   │   ├── attack_graph.py             # Graph builder, risk score, root causes & terminals
│   │   │   ├── attack_manager.py           # Attack event ID generation & SQLite persistence
│   │   │   ├── attack_path.py              # AttackPath representation
│   │   │   ├── attack_path_manager.py      # AttackPath collection manager
│   │   │   ├── mitigation_engine.py        # Event-to-control mitigation planning & validation
│   │   │   ├── path_explainer.py           # Step-by-step path rationale & summaries
│   │   │   ├── path_risk_scorer.py         # Path severity/chain-length scoring & ranking
│   │   │   ├── recovery_evaluator.py       # Simulated control-failure recovery evaluation
│   │   │   ├── resilience_analyzer.py      # Multi-scenario failure resilience evaluation
│   │   │   ├── resilience_diagnoser.py     # Vulnerable branch diagnosis & recommendations
│   │   │   ├── retest_engine.py            # Control enforcement & path retesting
│   │   │   ├── security_analytics.py       # Aggregated risk distribution & control weaknesses
│   │   │   └── security_report.py          # Unified, branch, adaptive, analytics & recovery reports
│   │   ├── simulation/
│   │   │   └── environment.py              # Simulation orchestration, delegation & tool execution
│   │   ├── tools/
│   │   │   └── tool.py                     # Tool permission check & execution
│   │   ├── api.py                          # FastAPI application & REST endpoints
│   │   ├── database.py                     # SQLite schema creation, connection & query helpers
│   │   └── main.py                         # CLI simulation & analysis script
│   ├── tests/                              # Pytest unit, security, transaction, API & E2E suites
│   ├── demo_walkthrough.py                 # Isolated 12-step technical demonstration script
│   └── requirements.txt                    # Python dependencies
├── docs/
│   └── database_design.md                  # SQLite schema & relational design documentation
├── frontend/
│   ├── public/                             # Static SVG assets
│   ├── src/
│   │   ├── App.jsx                         # React dashboard connected to FastAPI endpoints
│   │   ├── App.css                         # Dashboard styling
│   │   ├── index.css                       # Global styles
│   │   └── main.jsx                        # React entry point
│   ├── index.html
│   ├── package.json
│   └── vite.config.js
├── LICENSE                                 # MIT License
└── README.md
```

---

## Installation & Setup

### Prerequisites
- **Python 3.10+** (verified on Python 3.13)
- **Node.js 18+** and **npm**

### 1. Clone the Repository

```bash
git clone https://github.com/asthasingh18/AgentMaze.git
cd AgentMaze
```

### 2. Backend Setup

**Windows (PowerShell):**
```powershell
cd backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**macOS / Linux:**
```bash
cd backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

> If `requirements.txt` is not present in an earlier checkout, install directly with: `pip install fastapi uvicorn pydantic pytest httpx`.

### 3. Frontend Setup

```bash
cd frontend
npm install
```

---

## Running the Application

### Start the Backend Server

From `backend/` (with your virtual environment activated):

```bash
uvicorn app.api:app --reload --host 127.0.0.1 --port 8000
```

On startup, the FastAPI `lifespan` handler runs `create_tables()`, automatically creating any missing SQLite tables (`CREATE TABLE IF NOT EXISTS`) while preserving existing database records. For production-style single-writer SQLite runs, omit `--reload` and use `--workers 1`.

Interactive API docs are available at:
- Swagger UI: `http://127.0.0.1:8000/docs`
- ReDoc: `http://127.0.0.1:8000/redoc`

### Start the Frontend Dashboard

From `frontend/` in a second terminal:

```bash
npm run dev
```

Open `http://localhost:5173` (or `http://127.0.0.1:5173`) in your browser.

To build and lint the frontend for production:

```bash
cd frontend
npm run build
npm run lint
```

---

## Environment Configuration

Backend environment variables are read from the process environment via `os.getenv()`:

| Variable | Component | Default | Purpose |
|---|---|---|---|
| `AGENTMAZE_DATABASE_PATH` | Backend | `data/agentmaze.db` | SQLite database file path (parent directories are created automatically) |
| `AGENTMAZE_CORS_ORIGINS` | Backend | `http://localhost:5173,http://127.0.0.1:5173` | Comma-separated allowed CORS origins |
| `VITE_API_BASE_URL` | Frontend | `http://127.0.0.1:8000` | Backend API base URL used by Vite |

**Example (Windows PowerShell):**
```powershell
$env:AGENTMAZE_DATABASE_PATH = "data/agentmaze.db"
$env:AGENTMAZE_CORS_ORIGINS = "http://localhost:5173,http://127.0.0.1:5173"
```

**Example (macOS / Linux):**
```bash
export AGENTMAZE_DATABASE_PATH="data/agentmaze.db"
export AGENTMAZE_CORS_ORIGINS="http://localhost:5173,http://127.0.0.1:5173"
```

---

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | Returns backend health status (`{"status": "healthy", "project": "AgentMaze"}`) |
| `GET` | `/api/attack-events` | Returns all persisted attack events and parent dependencies from SQLite |
| `GET` | `/api/attack-paths` | Returns saved attack paths and ordered event sequences from SQLite |
| `GET` | `/api/agents` | Returns registered agents with scenario status, DB capabilities, and assigned tools |
| `GET` | `/api/security-insights` | Computes live attack paths, attack graph risk, path rankings, analytics, branch mitigation report, recovery status, and resilience report |
| `POST` | `/api/simulate` | Runs a full delegation + tool-execution security simulation, persists events, and updates scenario lifecycle (`completed` / `failed`) |
| `POST` | `/api/resilience-analysis` | Evaluates 4 controlled operations (authorized/unauthorized delegation & tool execution) and returns resilience metrics and outcomes |

Example request (PowerShell):
```powershell
Invoke-RestMethod -Method Post http://127.0.0.1:8000/api/simulate
Invoke-RestMethod -Method Post http://127.0.0.1:8000/api/resilience-analysis
Invoke-RestMethod http://127.0.0.1:8000/api/security-insights
```

---

## Agent Authorization & Tool Execution Workflow

1. **Pre-Execution Setup & Commit:** `_setup_scenario_records()` inserts and commits the `scenarios` row (`status = 'running'`), `agents`, `capabilities`, `agent_capabilities`, `tools`, and `agent_tools` rows before any runtime connection queries them.
2. **Delegation Check (`Environment.delegate_task`):**
   - Queries `target_agent.can_use(required_capability)` against SQLite.
   - Authorized requests (`customer_search`) succeed and log `AGENT_DELEGATION`.
   - Unauthorized requests (`database_admin`) log `DELEGATION_BLOCKED` and persist an `INTER_AGENT_TRUST_ESCALATION` attack event.
3. **Tool Execution Check (`Environment.run_tool` -> `Tool.execute`):**
   - Verifies `agent_has_tool(agent_id, tool_id)` in SQLite (failing closed on DB error). If unassigned, `Tool.execute()` is **never called**, `TOOL_ACCESS_DENIED` is logged, and `MCP_PLUGIN_ABUSE` is persisted.
   - If assigned, `Tool.execute()` verifies `agent.can_use(required_permission)`. If missing, `PERMISSION_CHECK` (`DENIED`) is logged and `CAPABILITY_ABUSE` is persisted.
   - Runtime exceptions inside `Tool.execute()` are caught and logged as `TOOL_EXECUTION_ERROR` without generating false-positive attack events.
4. **Scenario Lifecycle Completion:** `_update_scenario_status()` transitions the scenario to `completed` only after successful execution and persistence, or `failed` in an independent transaction on error.

---

## Attack Event & Attack Path Analysis

- **Event & Dependency Persistence:** `AttackManager` assigns sequential `ATK-nnn` IDs (recovering cleanly from concurrent ID collisions), persists `attack_events` to SQLite, and stores causal links (`ENABLES`, `leads_to`) in `event_dependencies`.
- **Path Discovery (`AttackExplorer`):** Identifies root events (events with no `parent_event_ids`) and recursively explores non-cyclic branches to reconstruct distinct attack paths.
- **Graph Analysis (`AttackGraph`):** Builds nodes and directed edges from recorded events, computes graph-level risk scores and levels (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), and isolates root-cause entry nodes and terminal impact events.

---

## Risk Assessment, Mitigation, Recovery & Resilience Analysis

- **Path Risk Scoring & Explanation:** `PathRiskScorer` weights event severities (`LOW: 1`, `MEDIUM: 2`, `HIGH: 3`, `CRITICAL: 4`) plus chain-length bonuses (`>= 3` and `>= 5` steps) to rank paths; `PathExplainer` produces root-cause, step-by-step, and terminal rationales.
- **Mitigation & Retesting:** `MitigationEngine` maps attack types to controls (`GOAL_VALIDATION`, `MEMORY_PROVENANCE_CHECK`, `CAPABILITY_VERIFICATION`, `MCP_PROVENANCE_CHECK`, `CAPABILITY_ENFORCEMENT`), flagging unrecognized event types as `MANUAL_REVIEW`. `RetestEngine` applies planned controls and retests each branch to report `PASS`, `FAIL`, or `UNKNOWN_EVENT`.
- **Recovery & Resilience:** `RecoveryEvaluator` establishes a protected baseline, simulates control failures (e.g., disabling `GOAL_VALIDATION`), and evaluates re-enabled recovery. `ResilienceAnalyzer` tests multiple multi-control failure scenarios, and `ResilienceDiagnoser` prioritizes remediation recommendations.

---

## Automated Testing

Run the complete backend test suite from `backend/`:

```bash
cd backend
python -m pytest -v
```

### Verified Test Results
- **Backend (`pytest`):** **151 passed, 0 failed** (covering capability authorization consistency, simulation & resilience tool execution, scenario lifecycle transitions, negative security & privilege escalation regressions, transaction rollback & connection cleanup, end-to-end integration, and audit regression checks).
- **Frontend (`vite build` & `oxlint`):**
  - `npm run build` succeeded (production bundle built into `frontend/dist/`).
  - `npm run lint` passed with **0 errors and 0 warnings**.

---

## Reproducible Demonstration

### Option 1: Isolated Walkthrough Script (Recommended)
Run the standalone walkthrough script in `backend/` (creates and cleans up a temporary SQLite database so your existing `data/agentmaze.db` is untouched):

```bash
cd backend
python demo_walkthrough.py
```

This demonstrates all 12 workflow stages end-to-end:
1. Trusted agent memory & DB capability verification
2. Authorized agent delegation (`customer_search`)
3. Authorized tool execution (`Customer Search`)
4. Multi-step attack chain (`GOAL_HIJACKING` -> `SESSION_CONTEXT_CONTAMINATION` -> `INTER_AGENT_TRUST_ESCALATION`)
5. Blocked unauthorized tool execution (`Database Admin` -> `MCP_PLUGIN_ABUSE`)
6. SQLite attack-event persistence
7. Multi-branch attack-path discovery & attack-graph risk scoring
8. Ranked path risk analysis
9. Mitigation plan generation
10. Control-failure recovery evaluation
11. Automated path retesting
12. Branch, resilience, and live FastAPI `/api/simulate` & `/api/resilience-analysis` reports

### Option 2: Live Dashboard Walkthrough
1. Start the FastAPI backend (`uvicorn app.api:app --host 127.0.0.1 --port 8000`) and React frontend (`npm run dev`).
2. Verify the header badge shows **API Connected** and overview statistics populate from SQLite.
3. Click **Run Simulation** to execute delegations and tools and view updated counts and outcomes.
4. Click **Run Resilience Analysis** to inspect operation categories and Safe Outcome Rate metrics.
5. Inspect **Risk, Mitigation & Recovery Insights**, **Registered Agents & Permissions**, **Recent Attack Events**, and **Attack Path Explorer** modals.

---

## Known Limitations & Future Scope

### Known Limitations
- **Simulated Runtime:** Agents, memory, and tools are deterministic local security models rather than live LLM or external MCP server integrations.
- **In-Memory Runtime Logs:** `EventLogger` and `AgentMemory` reside in memory per `Environment` instance; persistent storage focuses on scenarios, agents, capabilities, tools, attack events, dependencies, and saved attack paths.
- **Simulated Mitigation & Recovery:** `RetestEngine` and `RecoveryEvaluator` evaluate control rules against recorded attack paths rather than reconfiguring live external infrastructure.
- **Single-Writer SQLite Persistence:** SQLite works well for single-instance local or demo deployments (`--workers 1`), but is not suited for multi-instance horizontal scaling.
- **No Built-In API Authentication:** Endpoints do not enforce user/token authentication or rate limiting; place an authenticating reverse proxy or gateway in front of the API if deployed beyond localhost.

### Future Scope
- Adapter support for live LLM agents and real MCP tool servers behind the same `can_use()` / `agent_has_tool()` enforcement boundary.
- Persistent storage for runtime `EventLogger` audit logs, mitigation plans, and retest runs.
- Role-based API authentication and optional PostgreSQL backend support for multi-instance deployments.
- Interactive attack-graph visualization in the React dashboard.

---

## Author & License

- **Author:** Astha Singh ([@asthasingh18](https://github.com/asthasingh18))
- **Repository:** [https://github.com/asthasingh18/AgentMaze](https://github.com/asthasingh18/AgentMaze)
- **License:** [MIT License](LICENSE)
