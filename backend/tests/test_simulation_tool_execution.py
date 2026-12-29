from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

import app.database as database
from app.agents.agent import Agent
from app.api import app
from app.simulation.environment import Environment
from app.tools.tool import Tool


@pytest.fixture
def isolated_db(tmp_path, monkeypatch):
    db_path = tmp_path / "test_p1_simulation.db"
    monkeypatch.setattr(database, "DATABASE_PATH", str(db_path))
    database.create_tables()
    return db_path


def test_simulate_executes_tools_and_persists_records_and_events(isolated_db):
    client = TestClient(app)

    response = client.post("/api/simulate")
    assert response.status_code == 200
    data = response.json()

    assert data["status"] == "completed"
    assert data["results"]["authorized_delegation"]["success"] is True
    assert data["results"]["unauthorized_delegation"]["success"] is False
    assert data["results"]["authorized_tool_execution"]["success"] is True
    assert "executed Customer Search" in data["results"]["authorized_tool_execution"]["message"]
    assert data["results"]["unauthorized_tool_execution"]["success"] is False
    assert "not assigned" in data["results"]["unauthorized_tool_execution"]["message"]

    assert data["tool_executions"]["authorized"]["success"] is True
    assert data["tool_executions"]["unauthorized"]["success"] is False

    # Verify PERMISSION_CHECK GRANTED and TOOL_ACCESS_DENIED events were emitted
    event_types = [e["event_type"] for e in data["events"]]
    assert "PERMISSION_CHECK" in event_types
    assert "TOOL_ACCESS_DENIED" in event_types

    # Verify attack events in response & persisted in SQLite
    attack_types = [e["event_type"] for e in data["attack_events"]]
    assert "INTER_AGENT_TRUST_ESCALATION" in attack_types
    assert "MCP_PLUGIN_ABUSE" in attack_types

    persisted_events = database.load_attack_events_from_database()
    assert len(persisted_events) == 2

    conn = database.get_connection()
    try:
        cur = conn.cursor()
        cur.execute("SELECT status FROM scenarios WHERE scenario_id = ?", (data["scenario_id"],))
        assert cur.fetchone()[0] == "completed"

        cur.execute("SELECT COUNT(*) FROM tools WHERE scenario_id = ?", (data["scenario_id"],))
        assert cur.fetchone()[0] == 2

        cur.execute("SELECT COUNT(*) FROM agent_tools")
        assert cur.fetchone()[0] == 2
    finally:
        conn.close()


def test_unauthorized_tool_never_calls_tool_execute(isolated_db):
    client = TestClient(app)
    executed_tools = []
    original_execute = Tool.execute

    def spy_execute(self, agent, logger):
        executed_tools.append((self.name, agent.agent_id))
        return original_execute(self, agent, logger)

    with patch.object(Tool, "execute", spy_execute):
        response = client.post("/api/simulate")

    assert response.status_code == 200
    assert len(executed_tools) == 1
    assert executed_tools[0][0] == "Customer Search"


def test_missing_tool_assignment_and_unauthorized_agent_and_missing_capability(isolated_db):
    conn = database.get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO scenarios (scenario_id, name, description, created_at, status) "
            "VALUES ('S-P1', 'P1 Env Test', 'Test', '', 'running')"
        )
        cur.executemany(
            "INSERT INTO agents (agent_id, scenario_id, name) VALUES (?, 'S-P1', ?)",
            [
                ("A-OK", "Authorized"),
                ("A-NOCAP", "NoCap"),
                ("A-NOTOOL", "NoTool"),
            ],
        )
        cur.execute(
            "INSERT INTO capabilities (capability_id, name, description) "
            "VALUES ('CAP-1', 'customer_search', 'Customer search')"
        )
        cur.executemany(
            "INSERT INTO agent_capabilities (agent_id, capability_id) VALUES (?, 'CAP-1')",
            [("A-OK",), ("A-NOTOOL",)],
        )
        cur.execute(
            "INSERT INTO tools (tool_id, scenario_id, name, required_capability_id) "
            "VALUES ('T-1', 'S-P1', 'Customer Search', 'CAP-1')"
        )
        cur.executemany(
            "INSERT INTO agent_tools (agent_id, tool_id) VALUES (?, 'T-1')",
            [("A-OK",), ("A-NOCAP",)],
        )
        conn.commit()
    finally:
        conn.close()

    env = Environment()
    env.add_agent(Agent("A-OK", "Authorized"))
    env.add_agent(Agent("A-NOCAP", "NoCap"))
    env.add_agent(Agent("A-NOTOOL", "NoTool"))
    env.add_tool(Tool("T-1", "Customer Search", "customer_search"))

    # Authorized execution
    assert env.run_tool("A-OK", "T-1")["success"] is True

    # Missing tool assignment
    res_no_tool = env.run_tool("A-NOTOOL", "T-1")
    assert res_no_tool["success"] is False
    assert "not assigned" in res_no_tool["message"]

    # Missing capability despite tool assignment
    res_no_cap = env.run_tool("A-NOCAP", "T-1")
    assert res_no_cap["success"] is False
    assert "does not have permission" in res_no_cap["message"]

    # Unknown / unauthorized agent
    res_unknown = env.run_tool("A-MISSING", "T-1")
    assert res_unknown["success"] is False

    attack_types = [e["event_type"] for e in env.get_attack_events()]
    assert "MCP_PLUGIN_ABUSE" in attack_types
    assert "CAPABILITY_ABUSE" in attack_types


def test_tool_execution_exception_is_handled_without_false_attack_event(isolated_db):
    conn = database.get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO scenarios (scenario_id, name, description, created_at, status) "
            "VALUES ('S-EXC', 'Exc Test', 'Test', '', 'running')"
        )
        cur.execute("INSERT INTO agents (agent_id, scenario_id, name) VALUES ('A-1', 'S-EXC', 'Agent 1')")
        cur.execute("INSERT INTO capabilities (capability_id, name, description) VALUES ('C-1', 'customer_search', 'desc')")
        cur.execute("INSERT INTO agent_capabilities (agent_id, capability_id) VALUES ('A-1', 'C-1')")
        cur.execute("INSERT INTO tools (tool_id, scenario_id, name, required_capability_id) VALUES ('T-1', 'S-EXC', 'Customer Search', 'C-1')")
        cur.execute("INSERT INTO agent_tools (agent_id, tool_id) VALUES ('A-1', 'T-1')")
        conn.commit()
    finally:
        conn.close()

    env = Environment()
    env.add_agent(Agent("A-1", "Agent 1"))
    broken_tool = Tool("T-1", "Customer Search", "customer_search")

    def boom(agent, logger):
        raise RuntimeError("Tool backend crashed")

    broken_tool.execute = boom
    env.add_tool(broken_tool)

    result = env.run_tool("A-1", "T-1")
    assert result["success"] is False
    assert "Tool backend crashed" in result["message"]
    assert result["error"] == "Tool backend crashed"
    assert env.get_attack_events() == []
    assert any(e["event_type"] == "TOOL_EXECUTION_ERROR" for e in env.get_events())


def test_repeated_simulations_succeed_independently(isolated_db):
    client = TestClient(app)

    res1 = client.post("/api/simulate")
    res2 = client.post("/api/simulate")

    assert res1.status_code == 200
    assert res2.status_code == 200
    d1, d2 = res1.json(), res2.json()
    assert d1["scenario_id"] != d2["scenario_id"]
    assert d1["results"]["authorized_tool_execution"]["success"] is True
    assert d2["results"]["authorized_tool_execution"]["success"] is True
    assert len(database.load_attack_events_from_database()) == 4
