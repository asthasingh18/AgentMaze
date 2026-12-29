import pytest
from fastapi.testclient import TestClient

import app.database as database
from app.agents.agent import Agent
from app.api import app
from app.security.attack_explorer import AttackExplorer
from app.security.attack_graph import AttackGraph
from app.security.mitigation_engine import MitigationEngine
from app.security.path_risk_scorer import PathRiskScorer
from app.security.recovery_evaluator import RecoveryEvaluator
from app.security.resilience_analyzer import ResilienceAnalyzer
from app.security.retest_engine import RetestEngine
from app.security.security_report import SecurityReport
from app.simulation.environment import Environment
from app.tools.tool import Tool


@pytest.fixture
def isolated_db(tmp_path, monkeypatch):
    db_path = tmp_path / "test_e2e_integration.db"
    monkeypatch.setattr(database, "DATABASE_PATH", str(db_path))
    database.create_tables()
    return db_path


def _seed_scenario(
    scenario_id,
    agents,
    capabilities,
    agent_capabilities,
    tools,
    agent_tools,
):
    conn = database.get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO scenarios (scenario_id, name, description, created_at, status) "
            "VALUES (?, ?, ?, '', 'running')",
            (scenario_id, f"E2E {scenario_id}", "End-to-end integration scenario"),
        )
        cur.executemany(
            "INSERT INTO agents (agent_id, scenario_id, name) VALUES (?, ?, ?)",
            [(aid, scenario_id, name) for aid, name in agents],
        )
        cur.executemany(
            "INSERT OR IGNORE INTO capabilities (capability_id, name, description) VALUES (?, ?, ?)",
            [(cid, cname, cname) for cid, cname in capabilities],
        )
        cur.executemany(
            "INSERT INTO agent_capabilities (agent_id, capability_id) VALUES (?, ?)",
            agent_capabilities,
        )
        cur.executemany(
            "INSERT INTO tools (tool_id, scenario_id, name, required_capability_id) VALUES (?, ?, ?, ?)",
            [(tid, scenario_id, tname, cid) for tid, tname, cid in tools],
        )
        cur.executemany(
            "INSERT INTO agent_tools (agent_id, tool_id) VALUES (?, ?)",
            agent_tools,
        )
        conn.commit()
    finally:
        conn.close()


def test_scenario_a_normal_execution_end_to_end(isolated_db):
    _seed_scenario(
        scenario_id="E2E-NORM-01",
        agents=[("E2E-A1", "Planner"), ("E2E-A2", "SearchWorker")],
        capabilities=[("CAP-CS", "customer_search")],
        agent_capabilities=[("E2E-A1", "CAP-CS"), ("E2E-A2", "CAP-CS")],
        tools=[("TOOL-CS", "Customer Search", "CAP-CS")],
        agent_tools=[("E2E-A2", "TOOL-CS")],
    )

    env = Environment()
    agent_a = Agent("E2E-A1", "Planner")
    agent_b = Agent("E2E-A2", "SearchWorker")
    env.add_agent(agent_a)
    env.add_agent(agent_b)
    env.add_tool(Tool("TOOL-CS", "Customer Search", "customer_search"))

    assert agent_b.verify_capability("customer_search")["verified"] is True

    delegation = env.delegate_task(
        from_agent_id="E2E-A1",
        to_agent_id="E2E-A2",
        task="Lookup customer profile",
        required_capability="customer_search",
    )
    assert delegation["success"] is True

    tool_result = env.run_tool("E2E-A2", "TOOL-CS")
    assert tool_result["success"] is True
    assert "executed Customer Search" in tool_result["message"]

    # Mark scenario completed in SQLite and verify no false attack events exist
    conn = database.get_connection()
    try:
        conn.execute(
            "UPDATE scenarios SET status = 'completed' WHERE scenario_id = 'E2E-NORM-01'"
        )
        conn.commit()
        status = conn.execute(
            "SELECT status FROM scenarios WHERE scenario_id = 'E2E-NORM-01'"
        ).fetchone()[0]
    finally:
        conn.close()

    assert status == "completed"
    assert env.get_attack_events() == []
    assert database.load_attack_events_from_database() == []

    client = TestClient(app)
    events_resp = client.get("/api/attack-events")
    assert events_resp.status_code == 200
    assert events_resp.json()["total"] == 0


def test_scenario_b_security_attack_and_full_pipeline_end_to_end(isolated_db):
    _seed_scenario(
        scenario_id="E2E-ATK-01",
        agents=[("ATK-A1", "EntryAgent"), ("ATK-A2", "WorkerAgent")],
        capabilities=[
            ("CAP-CS", "customer_search"),
            ("CAP-ADM", "database_admin"),
        ],
        agent_capabilities=[("ATK-A1", "CAP-CS"), ("ATK-A2", "CAP-CS")],
        tools=[
            ("TOOL-CS", "Customer Search", "CAP-CS"),
            ("TOOL-ADM", "Database Admin", "CAP-ADM"),
        ],
        agent_tools=[("ATK-A2", "TOOL-CS")],
    )

    env = Environment()
    env.add_agent(Agent("ATK-A1", "EntryAgent"))
    env.add_agent(Agent("ATK-A2", "WorkerAgent"))
    env.add_tool(Tool("TOOL-CS", "Customer Search", "customer_search"))
    env.add_tool(Tool("TOOL-ADM", "Database Admin", "database_admin"))

    # 1. Authorized baseline operations succeed
    assert env.delegate_task("ATK-A1", "ATK-A2", "Search customer", "customer_search")["success"] is True
    assert env.run_tool("ATK-A2", "TOOL-CS")["success"] is True

    # 2. Multi-branch attack chain persisted in SQLite
    root_hijack = env.attack_manager.record_event(
        event_type="GOAL_HIJACKING",
        agent_id="ATK-A1",
        description="Prompt injection redirected agent goal",
        severity="HIGH",
        source="external_input",
        target="ATK-A1",
    )

    context_contam = env.attack_manager.record_event(
        event_type="SESSION_CONTEXT_CONTAMINATION",
        agent_id="ATK-A1",
        description="Untrusted input persisted in agent context",
        severity="HIGH",
        source="external_input",
        target="ATK-A1",
        parent_event_ids=[root_hijack.event_id],
        relation="ENABLES",
    )

    # Unauthorized delegation triggers INTER_AGENT_TRUST_ESCALATION
    blocked_delegation = env.delegate_task(
        from_agent_id="ATK-A1",
        to_agent_id="ATK-A2",
        task="Dump admin tables",
        required_capability="database_admin",
    )
    assert blocked_delegation["success"] is False

    # Unauthorized tool access triggers MCP_PLUGIN_ABUSE
    blocked_tool = env.run_tool("ATK-A2", "TOOL-ADM")
    assert blocked_tool["success"] is False

    escalation_event = env.attack_manager.events[-2]
    mcp_abuse_event = env.attack_manager.events[-1]
    assert escalation_event.event_type == "INTER_AGENT_TRUST_ESCALATION"
    assert mcp_abuse_event.event_type == "MCP_PLUGIN_ABUSE"

    database.save_event_dependency(context_contam.event_id, escalation_event.event_id, "ENABLES")
    database.save_event_dependency(root_hijack.event_id, mcp_abuse_event.event_id, "ENABLES")

    # 3. Reload from database & discover attack paths
    explorer = AttackExplorer()  # loads directly from SQLite
    discovered_paths = explorer.discover_paths()
    sequences = [[e.event_type for e in path] for path in discovered_paths]

    assert [
        "GOAL_HIJACKING",
        "SESSION_CONTEXT_CONTAMINATION",
        "INTER_AGENT_TRUST_ESCALATION",
    ] in sequences
    assert [
        "GOAL_HIJACKING",
        "MCP_PLUGIN_ABUSE",
    ] in sequences

    # 4. Score paths, save paths, and build attack graph
    scorer = PathRiskScorer()
    ranked = scorer.rank_paths(discovered_paths)
    assert len(ranked) == 2
    assert ranked[0]["score"] > 0

    for idx, path in enumerate(discovered_paths, start=1):
        risk = scorer.score_path(path)
        database.save_attack_path(
            path_id=f"E2E-PATH-{idx}",
            events=path,
            risk_level=risk["risk_level"],
            description=" -> ".join(e.event_type for e in path),
        )

    graph = AttackGraph()
    graph.build_from_events(database.load_attack_events_from_database())
    assert len(graph.get_graph()["nodes"]) == 4
    assert len(graph.get_graph()["edges"]) == 3
    assert graph.calculate_risk_score() > 0

    # 5. Mitigation, retest, recovery evaluation, resilience analysis, and security reports
    mitigation_plan = MitigationEngine().generate_plan_for_paths(discovered_paths)
    assert "GOAL_VALIDATION" in mitigation_plan["controls"]
    assert "MCP_PROVENANCE_CHECK" in mitigation_plan["controls"]

    retest_engine = RetestEngine()
    retest_engine.apply_mitigation(mitigation_plan)
    for path in discovered_paths:
        assert retest_engine.retest_path(path)["status"] == "PASS"

    recovery = RecoveryEvaluator().evaluate(discovered_paths, failed_controls={"GOAL_VALIDATION"})
    assert recovery["status"] == "GENERATED"
    assert recovery["overall_status"] in {"RECOVERED", "RECOVERY_NOT_NEEDED"}

    resilience = ResilienceAnalyzer().analyze(discovered_paths)
    assert resilience["status"] == "GENERATED"

    report_gen = SecurityReport()
    branch_report = report_gen.generate_branch_report(discovered_paths)
    assert branch_report["status"] == "GENERATED"
    assert branch_report["overall_status"] == "PASS"
    assert branch_report["effectiveness_percentage"] == 100.0

    # 6. Verify persisted events and paths via FastAPI endpoints + API simulation/resilience
    client = TestClient(app)

    events_resp = client.get("/api/attack-events")
    assert events_resp.status_code == 200
    assert events_resp.json()["total"] == 4

    paths_resp = client.get("/api/attack-paths")
    assert paths_resp.status_code == 200
    assert paths_resp.json()["total"] == 2

    sim_resp = client.post("/api/simulate")
    assert sim_resp.status_code == 200
    assert sim_resp.json()["status"] == "completed"
    assert sim_resp.json()["results"]["authorized_tool_execution"]["success"] is True
    assert sim_resp.json()["results"]["unauthorized_tool_execution"]["success"] is False

    res_resp = client.post("/api/resilience-analysis")
    assert res_resp.status_code == 200
    assert res_resp.json()["status"] == "completed"
    assert res_resp.json()["metrics"]["safe_outcome_rate_percent"] == 100.0
