import sqlite3
from unittest.mock import patch

import pytest

import app.database as database
from app.agents.agent import Agent
from app.logging.event_logger import EventLogger
from app.simulation.environment import Environment
from app.tools.tool import Tool


@pytest.fixture
def isolated_db(tmp_path, monkeypatch):
    db_path = tmp_path / "test_p5_auth.db"
    monkeypatch.setattr(database, "DATABASE_PATH", str(db_path))
    database.create_tables()

    conn = database.get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO scenarios (scenario_id, name, description, created_at, status) "
            "VALUES ('S1', 'Auth Test', 'P5 test', '', 'running')"
        )
        cur.executemany(
            "INSERT INTO agents (agent_id, scenario_id, name) VALUES (?, 'S1', ?)",
            [
                ("AUTH-A1", "Authorized Agent"),
                ("UNAUTH-A2", "Unauthorized Agent"),
            ],
        )
        cur.executemany(
            "INSERT INTO capabilities (capability_id, name, description) VALUES (?, ?, ?)",
            [
                ("C1", "customer_search", "Customer search"),
                ("C2", "database_admin", "Database admin"),
            ],
        )
        cur.execute(
            "INSERT INTO agent_capabilities (agent_id, capability_id) VALUES ('AUTH-A1', 'C1')"
        )
        cur.execute(
            "INSERT INTO tools (tool_id, scenario_id, name, required_capability_id) "
            "VALUES ('T1', 'S1', 'Customer Search', 'C1')"
        )
        cur.execute(
            "INSERT INTO agent_tools (agent_id, tool_id) VALUES ('AUTH-A1', 'T1')"
        )
        conn.commit()
    finally:
        conn.close()

    return db_path


def test_authorized_agent_passes_all_methods(isolated_db):
    agent = Agent("AUTH-A1", "Authorized Agent")

    assert agent.can_use("customer_search") is True
    assert agent.has_capability("customer_search") is True
    verification = agent.verify_capability("customer_search")
    assert verification == {
        "agent_id": "AUTH-A1",
        "capability": "customer_search",
        "verified": True,
    }


def test_unauthorized_agent_denied_across_all_methods(isolated_db):
    agent = Agent("UNAUTH-A2", "Unauthorized Agent")

    assert agent.can_use("customer_search") is False
    assert agent.has_capability("customer_search") is False
    with pytest.raises(PermissionError):
        agent.verify_capability("customer_search")


def test_missing_agent_denied_across_all_methods(isolated_db):
    agent = Agent("MISSING-999", "Missing Agent", permissions=["customer_search"])

    assert agent.can_use("customer_search") is False
    assert agent.has_capability("customer_search") is False
    with pytest.raises(PermissionError):
        agent.verify_capability("customer_search")


def test_missing_capability_denied_even_for_authorized_agent(isolated_db):
    agent = Agent("AUTH-A1", "Authorized Agent")

    assert agent.can_use("nonexistent_cap") is False
    assert agent.has_capability("nonexistent_cap") is False
    assert agent.can_use("") is False
    assert agent.can_use(None) is False
    with pytest.raises(PermissionError):
        agent.verify_capability("database_admin")


def test_database_lookup_failure_fails_closed(isolated_db):
    agent = Agent("AUTH-A1", "Authorized Agent", permissions=["customer_search"])

    with patch(
        "app.agents.agent.get_agent_capabilities",
        side_effect=sqlite3.OperationalError("database is locked"),
    ):
        assert agent.can_use("customer_search") is False
        assert agent.has_capability("customer_search") is False
        with pytest.raises(PermissionError):
            agent.verify_capability("customer_search")


def test_in_memory_permission_mismatch_never_used_as_fallback(isolated_db):
    # Agent has database_admin in memory, but DB only grants customer_search (for AUTH-A1) or nothing (for UNAUTH-A2)
    unauth = Agent("UNAUTH-A2", "Unauthorized Agent", permissions=["customer_search", "database_admin"])
    assert unauth.can_use("customer_search") is False
    assert unauth.has_capability("customer_search") is False
    with pytest.raises(PermissionError):
        unauth.verify_capability("customer_search")

    # Agent has empty in-memory permissions, but DB grants customer_search
    auth = Agent("AUTH-A1", "Authorized Agent", permissions=[])
    assert auth.can_use("customer_search") is True
    assert auth.has_capability("customer_search") is True
    assert auth.verify_capability("customer_search")["verified"] is True


def test_consistency_across_methods_and_tool_and_environment(isolated_db):
    auth = Agent("AUTH-A1", "Authorized Agent", permissions=[])
    unauth = Agent("UNAUTH-A2", "Unauthorized Agent", permissions=["customer_search"])
    tool = Tool("T1", "Customer Search", "customer_search")
    logger = EventLogger()

    # Tool.execute delegates to agent.can_use
    res_ok = tool.execute(auth, logger)
    assert res_ok["success"] is True
    res_denied = tool.execute(unauth, logger)
    assert res_denied["success"] is False

    # has_capability and verify_capability delegate to can_use without recursion
    with patch.object(auth, "can_use", return_value=False) as mock_can_use:
        assert auth.has_capability("customer_search") is False
        with pytest.raises(PermissionError):
            auth.verify_capability("customer_search")
        assert mock_can_use.call_count == 2

    # Environment delegation and run_tool respect DB-backed authorization
    env = Environment()
    env.add_agent(auth)
    env.add_agent(unauth)
    env.add_tool(tool)

    assert env.run_tool("AUTH-A1", "T1")["success"] is True
    assert env.delegate_task("UNAUTH-A2", "AUTH-A1", "Search", "customer_search")["success"] is True
    assert env.delegate_task("AUTH-A1", "UNAUTH-A2", "Search", "customer_search")["success"] is False
