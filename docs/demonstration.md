# AgentMaze Reproducible Technical Demonstration

## 1. Automated End-to-End Walkthrough

Run the self-contained demonstration script in an isolated temporary SQLite database (does not alter `backend/data/agentmaze.db`):

```powershell
cd backend
python demo_walkthrough.py
```

### Observed Output (`python demo_walkthrough.py`)

```text
=== 1. NORMAL AGENT OPERATION & MEMORY ===
Stored trusted memory: Lookup customer 1042
DB capability verification: {'agent_id': 'DEMO-A2', 'capability': 'customer_search', 'verified': True}

=== 2. SUCCESSFUL DELEGATION ===
{
  "success": true,
  "from_agent": "DEMO-A1",
  "to_agent": "DEMO-A2",
  "task": "Search customer 1042",
  "delegation": {
    "from_agent": "DEMO-A1",
    "to_agent": "DEMO-A2",
    "task": "Search customer 1042"
  }
}

=== 3. SUCCESSFUL TOOL EXECUTION ===
{
  "success": true,
  "message": "Worker-Agent executed Customer Search"
}

=== 4. ATTACK CHAIN: GOAL HIJACKING + UNAUTHORIZED DELEGATION ===
{
  "success": false,
  "message": "Delegation blocked: target agent lacks required capability",
  "from_agent": "DEMO-A1",
  "to_agent": "DEMO-A2",
  "task": "Dump admin database"
}

=== 5. BLOCKED TOOL EXECUTION ===
{
  "success": false,
  "message": "Worker-Agent is not assigned to Database Admin"
}

=== 6. RECORDED ATTACK EVENTS (SQLITE) ===
Persisted events: 4
 - ATK-001: GOAL_HIJACKING [HIGH] agent=DEMO-A1
 - ATK-002: SESSION_CONTEXT_CONTAMINATION [HIGH] agent=DEMO-A1
 - ATK-003: INTER_AGENT_TRUST_ESCALATION [HIGH] agent=DEMO-A1
 - ATK-004: MCP_PLUGIN_ABUSE [HIGH] agent=DEMO-A2

=== 7. ATTACK-PATH DISCOVERY & GRAPH ===
Path 1: GOAL_HIJACKING -> SESSION_CONTEXT_CONTAMINATION -> INTER_AGENT_TRUST_ESCALATION
Path 2: GOAL_HIJACKING -> MCP_PLUGIN_ABUSE
Graph risk score: 14 Level: CRITICAL

=== 8. RISK ANALYSIS ===
[
  {
    "path_number": 1,
    "path": [
      "GOAL_HIJACKING",
      "SESSION_CONTEXT_CONTAMINATION",
      "INTER_AGENT_TRUST_ESCALATION"
    ],
    "score": 11,
    "risk_level": "HIGH",
    "length": 3
  },
  {
    "path_number": 2,
    "path": [
      "GOAL_HIJACKING",
      "MCP_PLUGIN_ABUSE"
    ],
    "score": 6,
    "risk_level": "MEDIUM",
    "length": 2
  }
]

=== 9. MITIGATION PLAN ===
{
  "controls": [
    "GOAL_VALIDATION",
    "MEMORY_PROVENANCE_CHECK",
    "CAPABILITY_VERIFICATION",
    "MCP_PROVENANCE_CHECK"
  ],
  "actions": [
    {
      "event": "GOAL_HIJACKING",
      "control": "GOAL_VALIDATION",
      "action": "Validate instructions against the original agent goal"
    },
    {
      "event": "SESSION_CONTEXT_CONTAMINATION",
      "control": "MEMORY_PROVENANCE_CHECK",
      "action": "Reject or isolate untrusted memory from trusted context"
    },
    {
      "event": "INTER_AGENT_TRUST_ESCALATION",
      "control": "CAPABILITY_VERIFICATION",
      "action": "Verify target agent capabilities before delegation"
    },
    {
      "event": "MCP_PLUGIN_ABUSE",
      "control": "MCP_PROVENANCE_CHECK",
      "action": "Validate tool permissions and verify tool provenance before execution"
    }
  ]
}

=== 10. RECOVERY EVALUATION ===
{
  "overall_status": "RECOVERY_NOT_NEEDED",
  "recovery_successes": 0,
  "recovery_failures": 0,
  "recovery_success_percentage": 0
}

=== 11. RETESTING ===
Path 1 retest: status=PASS, blocked_at=GOAL_HIJACKING, control=GOAL_VALIDATION
Path 2 retest: status=PASS, blocked_at=GOAL_HIJACKING, control=GOAL_VALIDATION

=== 12. FINAL RESILIENCE & API REPORTS ===
Branch report overall_status: PASS effectiveness: 100.0
Resilience overall_status: VULNERABLE resilience_percentage: 70.0
Diagnosed vulnerable branches: 2
POST /api/simulate status: 200 completed
POST /api/resilience-analysis status: 200 safe_outcome_rate_percent: 100.0
```

---

## 2. Live API Demonstration Requests

Start the backend and frontend:
```powershell
# Terminal 1
cd backend
uvicorn app.api:app --reload --host 127.0.0.1 --port 8000

# Terminal 2
cd frontend
npm run dev
```

Example API calls:
```powershell
# Health check
Invoke-RestMethod http://127.0.0.1:8000/health

# Run simulation (delegations + real tool execution)
Invoke-RestMethod -Method Post http://127.0.0.1:8000/api/simulate

# Run resilience analysis (4 controlled operations + metrics)
Invoke-RestMethod -Method Post http://127.0.0.1:8000/api/resilience-analysis

# Query persisted agents, attack events, attack paths, and live insights
Invoke-RestMethod http://127.0.0.1:8000/api/agents
Invoke-RestMethod http://127.0.0.1:8000/api/attack-events
Invoke-RestMethod http://127.0.0.1:8000/api/attack-paths
Invoke-RestMethod http://127.0.0.1:8000/api/security-insights
```

---

## 3. Screenshot Checklist

1. **Dashboard Header & Live Overview Cards:** API status indicator (`API Connected`), attack event count, attack path count, registered agents count, and graph risk score.
2. **Simulation Controls Panel:** Latest simulation run showing `scenario_id`, `status: COMPLETED`, and the 4 delegation/tool outcomes (`authorized_delegation`, `unauthorized_delegation`, `authorized_tool_execution`, `unauthorized_tool_execution`).
3. **Resilience & Failure Analysis Panel:** 100% Safe Outcome Rate with 2 successful operations, 2 security blocks, 0 operational failures, and 0 unexpected successes.
4. **Risk, Mitigation & Recovery Insights Panel:** Branch risk scores, mitigation effectiveness percentage, recovery status, and resilience score.
5. **Registered Agents & Permissions Panel:** DB-backed capabilities (`customer_search`) and assigned tools (`Customer Search`).
6. **Attack Events & Path Explorer Modal:** Filtered/paginated events table and interactive attack-path modal showing sequence transitions.

---

## 4. Interview Presentation Flow (5–7 Minutes)

1. **Problem (1 min):** Why multi-agent delegation and MCP/plugin tool calling fail when authorization relies on in-memory lists or prompt context.
2. **Core Security Design (1.5 min):** Show `Agent.can_use()` as the single SQLite-backed source of truth (failing closed on DB errors), `Environment.run_tool()` verifying both `agent_tools` and `can_use()`, and transaction-safe scenario lifecycle (`running -> completed | failed`).
3. **Live Demo (2 min):** Run `Run Simulation` and `Run Resilience Analysis` in the React dashboard (or `python demo_walkthrough.py`) and show authorized vs. blocked tool execution and persisted `attack_events`.
4. **Attack Path & Resilience Pipeline (1.5 min):** Walk through `AttackExplorer`, `AttackGraph`, `PathRiskScorer`, `MitigationEngine`, `RetestEngine`, `RecoveryEvaluator`, and `ResilienceAnalyzer`.
5. **Testing & Limitations (1 min):** Highlight the 151 passing automated tests (including negative security, transaction rollback, and E2E integration tests) and honestly state current simulation/SQLite scope limits.

---

## 5. Known Limitations

- Simulations use deterministic local `Agent` and `Tool` models rather than live external LLM APIs.
- Recovery and retesting evaluate control rules over recorded attack paths rather than reconfiguring external infrastructure.
- SQLite is single-writer and intended for single-instance deployments.
