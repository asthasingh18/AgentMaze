import sqlite3
from unittest.mock import patch

import pytest

import app.database as database
from app.agents.agent import Agent
from app.simulation.environment import Environment
from app.tools.tool import Tool


@pytest.fixture
def security_env(tmp_path, monkeypatch):
    db_path = tmp_path / "test_p4_security.db"
    monkeypatch.setattr(database, "DATABASE_PATH", str(db_path))
    database.create_tables()

    conn = database.get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO scenarios (scenario_id, name, description, created_at, status) "
            "VALUES ('SEC-S1', 'Negative Security Suite', 'P4 tests', '', 'running')"
        )
        cur.executemany(
            "INSERT INTO agents (agent_id, scenario_id, name) VALUES (?, 'SEC-S1', ?)",
            [
                ("SEC-AUTH", "Authorized Agent"),
                ("SEC-UNAUTH", "Unauthorized Agent"),
                ("SEC-NO-CAP", "Assigned Without Capability"),
                ("SEC-NO-TOOL", "Capable Without Tool"),
                ("SEC-OTHER", "Cross-Agent Peer"),
            ],
        )
        cur.executemany(
            "INSERT INTO capabilities (capability_id, name, description) VALUES (?, ?, ?)",
            [
                ("CAP-CUST", "customer_search", "Search customers"),
                ("CAP-ADMIN", "database_admin", "Administer database"),
                ("CAP-PAY", "payment_access", "Access payments"),
            ],
        )
        cur.executemany(
            "INSERT INTO agent_capabilities (agent_id, capability_id) VALUES (?, ?)",
            [
                ("SEC-AUTH", "CAP-CUST"),
                ("SEC-NO-TOOL", "CAP-CUST"),
                ("SEC-OTHER", "CAP-PAY"),
            ],
        )
        cur.executemany(
            "INSERT INTO tools (tool_id, scenario_id, name, required_capability_id) VALUES (?, 'SEC-S1', ?, ?)",
            [
                ("TOOL-CUST", "Customer Search", "CAP-CUST"),
                ("TOOL-ADMIN", "Database Admin", "CAP-ADMIN"),
                ("TOOL-PAY", "Payment Processor", "CAP-PAY"),
            ],
        )
        cur.executemany(
            "INSERT INTO agent_tools (agent_id, tool_id) VALUES (?, ?)",
            [
                ("SEC-AUTH", "TOOL-CUST"),
                ("SEC-NO-CAP", "TOOL-CUST"),
                ("SEC-OTHER", "TOOL-PAY"),
            ],
        )
        conn.commit()
    finally:
        conn.close()

    env = Environment()
    for agent_id, name in [
        ("SEC-AUTH", "Authorized Agent"),
        ("SEC-UNAUTH", "Unauthorized Agent"),
        ("SEC-NO-CAP", "Assigned Without Capability"),
        ("SEC-NO-TOOL", "Capable Without Tool"),
        ("SEC-OTHER", "Cross-Agent Peer"),
    ]:
        env.add_agent(Agent(agent_id, name))

    env.add_tool(Tool("TOOL-CUST", "Customer Search", "customer_search"))
    env.add_tool(Tool("TOOL-ADMIN", "Database Admin", "database_admin"))
    env.add_tool(Tool("TOOL-PAY", "Payment Processor", "payment_access"))
    return env


def test_authorized_operations_produce_no_false_positive_security_findings(security_env):
    del_res = security_env.delegate_task("SEC-UNAUTH", "SEC-AUTH", "Search customers", "customer_search")
    tool_res = security_env.run_tool("SEC-AUTH", "TOOL-CUST")
    pay_res = security_env.run_tool("SEC-OTHER", "TOOL-PAY")

    assert del_res["success"] is True
    assert tool_res["success"] is True
    assert pay_res["success"] is True
    assert security_env.get_attack_events() == []
    assert database.load_attack_events_from_database() == []


def test_unauthorized_agent_and_missing_tool_assignment_blocked(security_env):
    executed = []
    with patch.object(Tool, "execute", lambda self, a, l: executed.append(self.tool_id) or {"success": True, "message": "ok"}):
        res_unauth = security_env.run_tool("SEC-UNAUTH", "TOOL-ADMIN")
        res_no_tool = security_env.run_tool("SEC-NO-TOOL", "TOOL-CUST")

    assert res_unauth["success"] is False
    assert res_no_tool["success"] is False
    assert executed == []

    attack_events = security_env.get_attack_events()
    assert len(attack_events) == 2
    assert all(e["event_type"] == "MCP_PLUGIN_ABUSE" for e in attack_events)
    assert len(database.load_attack_events_from_database()) == 2


def test_missing_capability_blocks_tool_execution_and_records_capability_abuse(security_env):
    res = security_env.run_tool("SEC-NO-CAP", "TOOL-CUST")

    assert res["success"] is False
    assert "does not have permission" in res["message"]

    attack_events = security_env.get_attack_events()
    assert len(attack_events) == 1
    assert attack_events[0]["event_type"] == "CAPABILITY_ABUSE"
    assert attack_events[0]["agent_id"] == "SEC-NO-CAP"
    assert attack_events[0]["target"] == "TOOL-CUST"


@pytest.mark.parametrize("bad_agent_id", ["INVALID-999", "", None])
def test_invalid_agent_id_blocked_everywhere(security_env, bad_agent_id):
    agent = Agent(bad_agent_id, "Bad Agent", permissions=["database_admin"])
    assert agent.can_use("database_admin") is False
    assert agent.has_capability("database_admin") is False
    with pytest.raises(PermissionError):
        agent.verify_capability("database_admin")

    tool_res = security_env.run_tool(bad_agent_id, "TOOL-CUST")
    del_res = security_env.delegate_task("SEC-AUTH", bad_agent_id, "Admin task", "database_admin")
    assert tool_res["success"] is False
    assert del_res["success"] is False
    assert security_env.get_attack_events() == []


def test_permission_lookup_failure_fails_closed(security_env):
    executed = []
    orig = Tool.execute

    def spy_execute(self, agent, logger):
        executed.append(self.tool_id)
        return orig(self, agent, logger)

    with patch.object(Tool, "execute", spy_execute):
        with patch("app.agents.agent.get_agent_capabilities", side_effect=sqlite3.OperationalError("DB error")):
            del_res = security_env.delegate_task("SEC-UNAUTH", "SEC-AUTH", "Search", "customer_search")
            tool_res = security_env.run_tool("SEC-AUTH", "TOOL-CUST")

    assert del_res["success"] is False
    assert tool_res["success"] is False
    # Tool.execute ran permission check (which returned False) and never returned success
    assert executed == ["TOOL-CUST"]

    with patch("app.database.agent_has_tool", side_effect=sqlite3.OperationalError("DB error")):
        res = security_env.run_tool("SEC-AUTH", "TOOL-CUST")
        assert res["success"] is False


def test_unauthorized_delegation_blocked_and_persisted(security_env):
    res = security_env.delegate_task("SEC-AUTH", "SEC-UNAUTH", "Administer DB", "database_admin")

    assert res["success"] is False
    assert "lacks required capability" in res["message"]

    attacks = security_env.get_attack_events()
    assert len(attacks) == 1
    assert attacks[0]["event_type"] == "INTER_AGENT_TRUST_ESCALATION"
    assert attacks[0]["source"] == "SEC-AUTH"
    assert attacks[0]["target"] == "SEC-UNAUTH"
    assert len(database.load_attack_events_from_database()) == 1


def test_cross_agent_permission_confusion_blocked(security_env):
    # SEC-AUTH has customer_search/TOOL-CUST, SEC-OTHER has payment_access/TOOL-PAY.
    # Neither may use the other's tool or receive delegations for the other's capability.
    res1 = security_env.run_tool("SEC-AUTH", "TOOL-PAY")
    res2 = security_env.run_tool("SEC-OTHER", "TOOL-CUST")
    res3 = security_env.delegate_task("SEC-AUTH", "SEC-OTHER", "Search", "customer_search")
    res4 = security_env.delegate_task("SEC-OTHER", "SEC-AUTH", "Pay", "payment_access")

    assert res1["success"] is False
    assert res2["success"] is False
    assert res3["success"] is False
    assert res4["success"] is False
    assert len(database.load_attack_events_from_database()) == 4


def test_repeated_unauthorized_requests_and_privilege_escalation_blocked(security_env):
    unauth = security_env.agents["SEC-UNAUTH"]
    # Attempt in-memory privilege escalation
    unauth.permissions.extend(["customer_search", "database_admin", "payment_access"])

    for _ in range(3):
        assert security_env.run_tool("SEC-UNAUTH", "TOOL-ADMIN")["success"] is False
        assert security_env.delegate_task("SEC-UNAUTH", "SEC-UNAUTH", "Escalate", "database_admin")["success"] is False

    persisted = database.load_attack_events_from_database()
    assert len(persisted) == 6
    assert len({e.event_id for e in persisted}) == 6

    # Database state remains consistent (SEC-UNAUTH still has no capabilities or tools)
    assert database.get_agent_capabilities("SEC-UNAUTH") == []
    assert database.agent_has_tool("SEC-UNAUTH", "TOOL-ADMIN") is False
