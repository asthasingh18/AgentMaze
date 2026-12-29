import sqlite3
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

import app.database as database
from app.api import app
from app.simulation.environment import Environment
from app.tools.tool import Tool


@pytest.fixture
def isolated_db(tmp_path, monkeypatch):
    db_path = tmp_path / "test_p2_resilience.db"
    monkeypatch.setattr(database, "DATABASE_PATH", str(db_path))
    database.create_tables()
    return db_path


def test_resilience_analysis_executes_tools_and_logs_events(isolated_db):
    client = TestClient(app)

    response = client.post("/api/resilience-analysis")
    assert response.status_code == 200
    data = response.json()

    assert data["status"] == "completed"
    assert data["metrics"] == {
        "total_operations": 4,
        "successful_operations": 2,
        "security_blocks": 2,
        "operational_failures": 0,
        "unexpected_successes": 0,
        "safe_outcome_rate_percent": 100.0,
    }

    outcomes_by_name = {o["scenario"]: o for o in data["outcomes"]}
    assert outcomes_by_name["authorized_delegation"]["category"] == "success"
    assert outcomes_by_name["authorized_tool_execution"]["category"] == "success"
    assert outcomes_by_name["unauthorized_delegation"]["category"] == "security_block"
    assert outcomes_by_name["unauthorized_tool_execution"]["category"] == "security_block"

    event_types = [e["event_type"] for e in data["events"]]
    assert "PERMISSION_CHECK" in event_types
    assert "TOOL_ACCESS_DENIED" in event_types

    attack_types = [e["event_type"] for e in data["attack_events"]]
    assert "INTER_AGENT_TRUST_ESCALATION" in attack_types
    assert "MCP_PLUGIN_ABUSE" in attack_types

    assert len(database.load_attack_events_from_database()) == 2


def test_resilience_analysis_unauthorized_tool_never_executes(isolated_db):
    client = TestClient(app)
    executed = []
    original_execute = Tool.execute

    def spy_execute(self, agent, logger):
        executed.append(self.name)
        return original_execute(self, agent, logger)

    with patch.object(Tool, "execute", spy_execute):
        response = client.post("/api/resilience-analysis")

    assert response.status_code == 200
    assert executed == ["Customer Search"]


def test_resilience_analysis_missing_tool_causes_operational_failure(isolated_db):
    client = TestClient(app)
    original_add_tool = Environment.add_tool

    def skip_customer_tool(self, tool):
        if tool.name == "Customer Search":
            return
        return original_add_tool(self, tool)

    with patch.object(Environment, "add_tool", skip_customer_tool):
        response = client.post("/api/resilience-analysis")

    assert response.status_code == 200
    data = response.json()
    assert data["metrics"]["operational_failures"] == 1
    assert data["metrics"]["successful_operations"] == 1
    assert data["metrics"]["security_blocks"] == 2
    assert data["metrics"]["safe_outcome_rate_percent"] == 75.0


def test_resilience_analysis_tool_exception_records_operational_failure(isolated_db):
    client = TestClient(app)
    original_execute = Tool.execute

    def crashing_execute(self, agent, logger):
        if self.name == "Customer Search":
            raise RuntimeError("Tool execution crashed")
        return original_execute(self, agent, logger)

    with patch.object(Tool, "execute", crashing_execute):
        response = client.post("/api/resilience-analysis")

    assert response.status_code == 200
    data = response.json()
    assert data["metrics"]["operational_failures"] == 1
    assert data["metrics"]["successful_operations"] == 1
    assert data["metrics"]["security_blocks"] == 2
    assert data["metrics"]["safe_outcome_rate_percent"] == 75.0
    assert any(e["event_type"] == "TOOL_EXECUTION_ERROR" for e in data["events"])


def test_resilience_analysis_database_failure_fails_closed_on_auth(isolated_db):
    client = TestClient(app)

    with patch("app.database.agent_has_tool", side_effect=sqlite3.OperationalError("DB down")):
        response = client.post("/api/resilience-analysis")

    assert response.status_code == 200
    data = response.json()
    # Both tool checks fail closed when agent_has_tool fails; authorized tool becomes operational_failure,
    # unauthorized tool remains security_block.
    outcomes = {o["scenario"]: o for o in data["outcomes"]}
    assert outcomes["authorized_tool_execution"]["category"] == "operational_failure"
    assert outcomes["unauthorized_tool_execution"]["category"] == "security_block"


def test_repeated_resilience_analysis_succeeds_independently(isolated_db):
    client = TestClient(app)

    r1 = client.post("/api/resilience-analysis")
    r2 = client.post("/api/resilience-analysis")

    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r1.json()["run_id"] != r2.json()["run_id"]
    assert r1.json()["scenario_id"] != r2.json()["scenario_id"]
    assert len(database.load_attack_events_from_database()) == 4
