# AgentMaze API Documentation

Base URL (local development): `http://127.0.0.1:8000`

Interactive OpenAPI/Swagger docs are also served automatically by FastAPI at `/docs` and `/redoc`.

---

## Endpoints

### 1. `GET /health`
Checks API availability.

**Response (`200 OK`):**
```json
{
  "status": "healthy",
  "project": "AgentMaze"
}
```

---

### 2. `GET /api/attack-events`
Returns all persisted attack events and their parent dependencies from SQLite (`attack_events` + `event_dependencies`).

**Response (`200 OK`):**
```json
{
  "total": 2,
  "events": [
    {
      "event_id": "ATK-001",
      "timestamp": "2026-12-27T14:25:00.000000",
      "event_type": "INTER_AGENT_TRUST_ESCALATION",
      "agent_id": "API-A-1234abcd",
      "description": "Agent attempted to delegate a task requiring an unauthorized capability",
      "severity": "HIGH",
      "source": "API-A-1234abcd",
      "target": "API-B-1234abcd",
      "parent_event_ids": [],
      "relation": null
    }
  ]
}
```

---

### 3. `GET /api/attack-paths`
Returns saved attack paths and their ordered event references from SQLite (`attack_paths` + `attack_path_events`).

**Response (`200 OK`):**
```json
{
  "total": 1,
  "attack_paths": [
    {
      "path_id": "DB-PATH-001",
      "created_at": "2026-12-27T14:25:00.000000",
      "risk_level": "HIGH",
      "description": "Calculated risk score: 11; path length: 3",
      "events": [
        { "event_order": 1, "event_id": "ATK-001", "event_type": "GOAL_HIJACKING" }
      ]
    }
  ]
}
```

---

### 4. `GET /api/agents`
Returns all persisted agents along with their scenario status, database-backed capabilities, and assigned tools.

**Response (`200 OK`):**
```json
{
  "total": 2,
  "agents": [
    {
      "agent_id": "API-A-1234abcd",
      "name": "API-Agent-A",
      "scenario_id": "API-S-1234abcd",
      "scenario_name": "Agent delegation security test",
      "scenario_status": "completed",
      "capabilities": ["customer_search"],
      "tools": [
        {
          "tool_id": "API-T-1234abcd",
          "name": "Customer Search",
          "required_capability": "customer_search"
        }
      ]
    }
  ]
}
```

---

### 5. `GET /api/security-insights`
Computes live attack-path discovery, attack graph metrics, path risk rankings, security analytics, branch-level mitigation retesting, recovery evaluation, and resilience analysis over persisted attack events.

**Response (`200 OK`):**
- `status`: `"GENERATED"` or `"NO_PATHS"`
- `total_events`: integer
- `discovered_path_count`: integer
- `attack_graph`: `{ node_count, edge_count, risk_score, risk_level, root_causes, terminal_events }`
- `ranked_paths`: list of scored attack paths sorted descending
- `analytics`: output of `SecurityAnalytics.generate_summary()`
- `branch_report`: output of `SecurityReport.generate_branch_report()`
- `recovery_report`: output of `SecurityReport.generate_recovery_report()`
- `resilience_report`: output of `ResilienceAnalyzer.analyze()`

---

### 6. `POST /api/simulate`
Creates a scenario (`status = 'running'`), persists agents, capabilities, tools, and assignments in SQLite, executes authorized and unauthorized delegations and real tool runs through `Environment`, persists resulting attack events, and updates scenario status to `completed` (or `failed` on runtime/persistence error).

**Response (`200 OK`):**
- `status`: `"completed"`
- `scenario`: `"Agent delegation security test"`
- `scenario_id`: `"API-S-<run_id>"`
- `results`: `{ authorized_delegation, unauthorized_delegation, authorized_tool_execution, unauthorized_tool_execution }`
- `tool_executions`: `{ authorized, unauthorized }`
- `events`: runtime `EventLogger` events
- `attack_events`: persisted `AttackEvent` dicts generated during the run

---

### 7. `POST /api/resilience-analysis`
Uses the same database-backed persistence and `Environment` execution pipeline as `/api/simulate`, evaluating 4 controlled operations (`authorized_delegation`, `authorized_tool_execution`, `unauthorized_delegation`, `unauthorized_tool_execution`) and computing resilience metrics.

**Response (`200 OK`):**
- `status`: `"completed"`
- `run_id`: `"<run_id>"`
- `scenario_id`: `"RES-S-<run_id>"`
- `metrics`: `{ total_operations, successful_operations, security_blocks, operational_failures, unexpected_successes, safe_outcome_rate_percent }`
- `outcomes`: array of scenario outcome objects (`scenario`, `category`, `success`, `message`)
- `events`: runtime `EventLogger` events
- `attack_events`: persisted `AttackEvent` dicts generated during the run
