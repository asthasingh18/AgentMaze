import sqlite3
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

import app.api as api_module
import app.database as database
from app.api import app
from app.simulation.environment import Environment


@pytest.fixture
def isolated_db(tmp_path, monkeypatch):
    db_path = tmp_path / "test_p6_lifecycle.db"
    monkeypatch.setattr(database, "DATABASE_PATH", str(db_path))
    database.create_tables()
    return db_path


def _fetch_scenario_status(scenario_id):
    conn = database.get_connection()
    try:
        cur = conn.cursor()
        cur.execute("SELECT status FROM scenarios WHERE scenario_id = ?", (scenario_id,))
        row = cur.fetchone()
        return row[0] if row else None
    finally:
        conn.close()


@pytest.mark.parametrize("endpoint", ["/api/simulate", "/api/resilience-analysis"])
def test_scenario_lifecycle_running_then_completed(isolated_db, endpoint):
    client = TestClient(app)
    observed_statuses_during_run = []
    original_delegate = Environment.delegate_task

    def spy_delegate(self, from_agent_id, to_agent_id, task, required_capability):
        conn = database.get_connection()
        try:
            cur = conn.cursor()
            cur.execute("SELECT status FROM scenarios")
            observed_statuses_during_run.extend(row[0] for row in cur.fetchall())
        finally:
            conn.close()
        return original_delegate(self, from_agent_id, to_agent_id, task, required_capability)

    with patch.object(Environment, "delegate_task", spy_delegate):
        response = client.post(endpoint)

    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "completed"
    assert "running" in observed_statuses_during_run
    assert _fetch_scenario_status(data["scenario_id"]) == "completed"


@pytest.mark.parametrize("endpoint", ["/api/simulate", "/api/resilience-analysis"])
def test_scenario_lifecycle_running_to_failed_on_execution_error(isolated_db, endpoint):
    client = TestClient(app)

    with patch.object(
        Environment,
        "delegate_task",
        side_effect=RuntimeError("Unexpected runtime failure"),
    ):
        with pytest.raises(RuntimeError, match="Unexpected runtime failure"):
            client.post(endpoint)

    conn = database.get_connection()
    try:
        cur = conn.cursor()
        cur.execute("SELECT scenario_id, status FROM scenarios")
        rows = cur.fetchall()
    finally:
        conn.close()

    assert len(rows) == 1
    assert rows[0][1] == "failed"


@pytest.mark.parametrize("endpoint", ["/api/simulate", "/api/resilience-analysis"])
def test_scenario_lifecycle_running_to_failed_on_attack_event_persistence_error(
    isolated_db, endpoint
):
    client = TestClient(app)

    with patch(
        "app.security.attack_manager.save_attack_event",
        side_effect=sqlite3.OperationalError("disk full"),
    ):
        with pytest.raises(sqlite3.OperationalError, match="disk full"):
            client.post(endpoint)

    conn = database.get_connection()
    try:
        cur = conn.cursor()
        cur.execute("SELECT status FROM scenarios")
        rows = cur.fetchall()
    finally:
        conn.close()

    assert rows == [("failed",)]


@pytest.mark.parametrize("endpoint", ["/api/simulate", "/api/resilience-analysis"])
def test_setup_rollback_does_not_update_rolled_back_scenario(isolated_db, endpoint):
    client = TestClient(app)

    with patch.object(
        api_module,
        "_ensure_capability",
        side_effect=RuntimeError("Capability insert failed"),
    ):
        with patch.object(api_module, "_update_scenario_status") as mock_update:
            with pytest.raises(RuntimeError, match="Capability insert failed"):
                client.post(endpoint)

    mock_update.assert_not_called()
    conn = database.get_connection()
    try:
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM scenarios")
        assert cur.fetchone()[0] == 0
    finally:
        conn.close()


def test_final_status_update_failure_does_not_return_completed(isolated_db):
    client = TestClient(app)

    with patch.object(
        api_module,
        "_update_scenario_status",
        side_effect=[RuntimeError("Commit failed"), None],
    ) as mock_update:
        with pytest.raises(RuntimeError, match="Commit failed"):
            client.post("/api/simulate")

    assert mock_update.call_count == 2
    assert mock_update.call_args_list[0].args[1] == "completed"
    assert mock_update.call_args_list[1].args[1] == "failed"


def test_foreign_key_integrity_enforced_for_scenario_children(isolated_db):
    conn = database.get_connection()
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO agents (agent_id, scenario_id, name) VALUES (?, ?, ?)",
                ("ORPHAN-A", "NONEXISTENT-SCENARIO", "Orphan"),
            )
            conn.commit()
    finally:
        conn.close()
