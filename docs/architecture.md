# AgentMaze System Architecture

## Overview

AgentMaze separates agent runtime simulation, database-backed authorization and persistence, HTTP API orchestration, security analytics, and frontend visualization into distinct layers.

```mermaid
flowchart TB
    subgraph Frontend["Frontend (frontend/src/App.jsx)"]
        Dashboard["Security Overview, Simulation Controls, Resilience Panel, Attack Events, Attack Path Explorer, Insights, Agents"]
    end

    subgraph API["FastAPI Layer (backend/app/api.py)"]
        Health["GET /health"]
        Events["GET /api/attack-events"]
        Paths["GET /api/attack-paths"]
        Agents["GET /api/agents"]
        Insights["GET /api/security-insights"]
        Simulate["POST /api/simulate"]
        Resilience["POST /api/resilience-analysis"]
    end

    subgraph Runtime["Simulation Runtime"]
        Env["Environment (simulation/environment.py)"]
        AgentCls["Agent (agents/agent.py)"]
        ToolCls["Tool (tools/tool.py)"]
        Logger["EventLogger (logging/event_logger.py)"]
        Memory["AgentMemory (memory/memory.py)"]
    end

    subgraph Database["SQLite Layer (database.py)"]
        Conn["get_connection(timeout=10) + PRAGMA foreign_keys = ON"]
        SQLite[("data/agentmaze.db")]
    end

    subgraph Analytics["Security & Resilience Pipeline (app/security/)"]
        AM["AttackManager / AttackEvent"]
        AE["AttackExplorer / AttackGraph"]
        Scorer["PathRiskScorer / PathExplainer"]
        Mit["MitigationEngine / RetestEngine"]
        Rec["RecoveryEvaluator / ResilienceAnalyzer / ResilienceDiagnoser"]
        Rep["SecurityReport"]
    end

    Dashboard -->|fetch JSON| API
    Simulate --> Conn
    Resilience --> Conn
    Simulate --> Env
    Resilience --> Env
    Events --> Conn
    Paths --> Conn
    Agents --> Conn
    Insights --> AE --> Scorer --> Mit --> Rec --> Rep

    Env --> AgentCls
    Env --> ToolCls
    Env --> Logger
    Env --> AM
    AgentCls --> Memory
    AgentCls -->|can_use| Conn
    Env -->|agent_has_tool| Conn
    AM -->|save_attack_event| Conn
    Conn --> SQLite
```

## Module Responsibilities

### 1. Database Layer (`backend/app/database.py`)
- Centralized `get_connection(timeout=10)` enabling `PRAGMA foreign_keys = ON`.
- Configurable `DATABASE_PATH` via `AGENTMAZE_DATABASE_PATH` (default `data/agentmaze.db`).
- `create_tables()` creates parent directories if needed and initializes all 10 tables using `CREATE TABLE IF NOT EXISTS`.
- Read/write helpers (`get_agent_capabilities`, `agent_has_tool`, `save_attack_event`, `save_event_dependency`, `load_attack_events_from_database`, `save_attack_path`, `get_saved_attack_paths`, `get_agents_with_permissions`) close connections in `finally` blocks and roll back write transactions on exception.

### 2. Authorization & Simulation Layer
- `Agent` (`backend/app/agents/agent.py`):
  - `can_use(capability)` is the single source of truth, querying `get_agent_capabilities(self.agent_id)` and failing closed (`False`) on missing/invalid input or DB exceptions.
  - `has_capability(capability)` delegates to `can_use()`.
  - `verify_capability(capability)` delegates to `can_use()` and raises `PermissionError` if unauthorized.
  - In-memory `self.permissions` is never used as an authorization fallback.
- `Tool` (`backend/app/tools/tool.py`):
  - `execute(agent, logger)` verifies `agent.can_use(self.required_permission)` before execution and logs `PERMISSION_CHECK` (`GRANTED` / `DENIED`).
- `Environment` (`backend/app/simulation/environment.py`):
  - `run_tool(agent_id, tool_id)` verifies agent and tool registration, checks DB tool assignment via `agent_has_tool(agent_id, tool_id)` (failing closed), logs `TOOL_ACCESS_DENIED` + records `MCP_PLUGIN_ABUSE` if unassigned, calls `tool.execute()`, handles tool runtime exceptions cleanly (`TOOL_EXECUTION_ERROR`), and records `CAPABILITY_ABUSE` when `tool.execute()` denies permission.
  - `delegate_task(...)` verifies target agent capability via `can_use()`, logs `CAPABILITY_VERIFICATION`, blocks unauthorized delegations (`DELEGATION_BLOCKED`), and records `INTER_AGENT_TRUST_ESCALATION`.

### 3. API & Lifecycle Layer (`backend/app/api.py`)
- FastAPI `lifespan` initializes schema tables on startup without modifying existing data.
- `_setup_scenario_records()` persists and commits `scenarios` (`status='running'`), `agents`, `capabilities`, `agent_capabilities`, `tools`, and `agent_tools` before runtime execution begins.
- `_execute_security_scenario()` runs authorized delegation, authorized tool execution, unauthorized delegation, and unauthorized tool execution through `Environment`.
- `_update_scenario_status()` updates the scenario to `completed` on success or `failed` on execution/persistence failure in a separate transaction.

### 4. Security Analysis & Reporting (`backend/app/security/`)
- `AttackManager` & `AttackEvent`: Generates sequential `ATK-nnn` IDs (recovering from concurrent PK collisions) and persists events + dependency edges in SQLite.
- `AttackExplorer`: Reconstructs multi-branch attack paths from SQLite or an `AttackManager`.
- `AttackGraph`: Builds directed node/edge graphs, computes graph risk scores/levels, and identifies root causes and terminal events.
- `PathRiskScorer` & `PathExplainer`: Scores/ranks paths by event severity and chain length and generates step-by-step rationales.
- `MitigationEngine` & `RetestEngine`: Maps attack event types to defensive controls (`GOAL_VALIDATION`, `MEMORY_PROVENANCE_CHECK`, `CAPABILITY_VERIFICATION`, `MCP_PROVENANCE_CHECK`, `CAPABILITY_ENFORCEMENT`) and retests paths with all or selectively disabled controls.
- `RecoveryEvaluator`, `ResilienceAnalyzer`, `ResilienceDiagnoser`, & `SecurityReport`: Evaluate recovery behavior after simulated control failures, benchmark multi-scenario resilience, diagnose vulnerable branches, and produce unified, branch-level, adaptive, analytics, and recovery reports.
