from fastapi.testclient import TestClient

import app.api as api_module
import app.database as database


def test_seed_demo_data_populates_fresh_empty_database_once(tmp_path, monkeypatch):
    db_path = tmp_path / "fresh_prod.db"
    monkeypatch.setattr(database, "DATABASE_PATH", str(db_path))
    database.create_tables()

    seeded_first = database.seed_demo_data_if_empty()
    assert seeded_first is True

    # Running again must be a strict no-op (idempotent, no duplicates)
    seeded_second = database.seed_demo_data_if_empty()
    assert seeded_second is False

    agents = database.get_agents_with_permissions()
    events = database.load_attack_events_from_database()
    paths = database.get_saved_attack_paths()

    assert len(agents) == 2
    assert len(events) == 4
    assert len(paths) == 2

    # Verify DB-backed capabilities and tool assignments work with seeded records
    assert database.get_agent_capabilities("DEMO-AGENT-02") == ["customer_search"]
    assert database.agent_has_tool("DEMO-AGENT-02", "TOOL-SEED-CUST") is True
    assert database.agent_has_tool("DEMO-AGENT-02", "TOOL-SEED-ADMIN") is False


def test_seed_demo_data_never_modifies_existing_populated_database(tmp_path, monkeypatch):
    db_path = tmp_path / "existing.db"
    monkeypatch.setattr(database, "DATABASE_PATH", str(db_path))
    database.create_tables()

    conn = database.get_connection()
    try:
        conn.execute(
            "INSERT INTO scenarios (scenario_id, name, description, created_at, status) "
            "VALUES ('EXISTING-S1', 'Existing', 'Keep intact', '', 'completed')"
        )
        conn.execute(
            "INSERT INTO agents (agent_id, scenario_id, name) "
            "VALUES ('EXISTING-A1', 'EXISTING-S1', 'Existing Agent')"
        )
        conn.commit()
    finally:
        conn.close()

    assert database.seed_demo_data_if_empty() is False

    conn = database.get_connection()
    try:
        scenario_ids = [r[0] for r in conn.execute("SELECT scenario_id FROM scenarios").fetchall()]
        event_count = conn.execute("SELECT COUNT(*) FROM attack_events").fetchone()[0]
    finally:
        conn.close()

    assert scenario_ids == ["EXISTING-S1"]
    assert event_count == 0


def test_lifespan_seeds_fresh_db_and_powers_all_dashboard_endpoints(tmp_path, monkeypatch):
    db_path = tmp_path / "render_cold_start.db"
    monkeypatch.setattr(database, "DATABASE_PATH", str(db_path))

    with TestClient(api_module.app) as client:
        assert client.get("/health").status_code == 200

        agents = client.get("/api/agents").json()
        events = client.get("/api/attack-events").json()
        paths = client.get("/api/attack-paths").json()
        insights = client.get("/api/security-insights").json()

        assert agents["total"] == 2
        assert events["total"] == 4
        assert paths["total"] == 2
        assert insights["status"] == "GENERATED"
        assert insights["discovered_path_count"] == 2
        assert insights["attack_graph"]["risk_score"] > 0
        assert insights["branch_report"]["status"] == "GENERATED"
        assert insights["recovery_report"]["status"] == "GENERATED"
        assert insights["resilience_report"]["status"] == "GENERATED"

        # Running a simulation after cold-start seed still succeeds cleanly
        sim = client.post("/api/simulate")
        assert sim.status_code == 200
        assert sim.json()["status"] == "completed"


def test_cors_origins_strips_trailing_slashes(monkeypatch):
    monkeypatch.setenv(
        "AGENTMAZE_CORS_ORIGINS",
        "https://agentmaze.vercel.app/, http://localhost:5173/ ",
    )
    assert api_module._get_cors_origins() == [
        "https://agentmaze.vercel.app",
        "http://localhost:5173",
    ]
