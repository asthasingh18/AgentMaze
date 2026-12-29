import importlib
import pytest
from fastapi.testclient import TestClient

import app.api as api_module
import app.database as database
from app.agents.agent import Agent
from app.security.attack_manager import AttackManager
from app.security.resilience_diagnoser import ResilienceDiagnoser
from app.simulation.environment import Environment


@pytest.fixture
def isolated_db(tmp_path, monkeypatch):
    db_path = tmp_path / "nested_dir" / "audit_test.db"
    monkeypatch.setattr(database, "DATABASE_PATH", str(db_path))
    database.create_tables()

    conn = database.get_connection()
    try:
        conn.execute(
            "INSERT INTO scenarios (scenario_id, name, description, created_at, status) "
            "VALUES ('AUD-S1', 'Audit', 'Test', '', 'running')"
        )
        conn.execute(
            "INSERT INTO agents (agent_id, scenario_id, name) VALUES ('AUD-A1', 'AUD-S1', 'Agent 1')"
        )
        conn.commit()
    finally:
        conn.close()

    return db_path


def test_create_tables_creates_parent_directory(isolated_db):
    assert isolated_db.exists()


def test_concurrent_attack_managers_recover_from_event_id_collision(isolated_db):
    mgr1 = AttackManager()
    mgr2 = AttackManager()

    # Both initially expect ATK-001
    assert mgr1.next_event_id == 1
    assert mgr2.next_event_id == 1

    e1 = mgr1.record_event("CAPABILITY_ABUSE", "AUD-A1", "First event", severity="HIGH")
    e2 = mgr2.record_event("MCP_PLUGIN_ABUSE", "AUD-A1", "Second concurrent event", severity="HIGH")

    assert e1.event_id == "ATK-001"
    assert e2.event_id == "ATK-002"
    assert len(database.load_attack_events_from_database()) == 2


def test_store_memory_rejects_unknown_agent():
    env = Environment()
    with pytest.raises(ValueError, match="Agent UNKNOWN not found"):
        env.store_memory("UNKNOWN", "secret", "external", "UNTRUSTED")


def test_agent_rejects_whitespace_and_non_string_capabilities_and_copies_permissions(isolated_db):
    perms = ["customer_search"]
    agent = Agent("AUD-A1", "Agent 1", permissions=perms)
    perms.append("database_admin")

    assert "database_admin" not in agent.permissions
    assert agent.can_use("   ") is False
    assert agent.can_use(123) is False


def test_cors_origins_env_override(monkeypatch):
    monkeypatch.setenv("AGENTMAZE_CORS_ORIGINS", "https://app.example.com, https://admin.example.com")
    assert api_module._get_cors_origins() == [
        "https://app.example.com",
        "https://admin.example.com",
    ]


def test_lifespan_initializes_fresh_database(tmp_path, monkeypatch):
    fresh_db = tmp_path / "fresh" / "agentmaze.db"
    monkeypatch.setattr(database, "DATABASE_PATH", str(fresh_db))

    with TestClient(api_module.app) as client:
        resp = client.get("/health")
        assert resp.status_code == 200
        assert fresh_db.exists()


def test_resilience_diagnoser_supports_capability_enforcement():
    diagnoser = ResilienceDiagnoser()
    report = diagnoser.diagnose({
        "status": "GENERATED",
        "results": [
            {
                "scenario": 1,
                "disabled_controls": ["CAPABILITY_ENFORCEMENT"],
                "branch_results": [
                    {
                        "branch": 1,
                        "status": "FAIL",
                        "executed_steps": [{"event_type": "CAPABILITY_ABUSE"}],
                        "blocked_at": None,
                    }
                ],
            }
        ],
        "vulnerable_branches": [
            {
                "branch": 1,
                "attack_sequence": ["CAPABILITY_ABUSE"],
                "vulnerable_scenarios": [1],
            }
        ],
    })

    assert report["recommendations"][0]["control"] == "CAPABILITY_ENFORCEMENT"
    assert report["recommendations"][0]["priority"] == 3
