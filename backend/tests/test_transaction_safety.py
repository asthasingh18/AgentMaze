import sqlite3
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

import app.api as api_module
import app.database as database
from app.api import app
from app.security.attack_event import AttackEvent
from app.security.attack_manager import AttackManager


@pytest.fixture
def isolated_db(tmp_path, monkeypatch):
    db_path = tmp_path / "test_p7_transactions.db"
    monkeypatch.setattr(database, "DATABASE_PATH", str(db_path))
    database.create_tables()
    return db_path


def _assert_setup_failure_rolls_back_and_closes(endpoint, fail_on_call_index):
    mock_connection = MagicMock()
    mock_cursor = mock_connection.cursor.return_value
    # Simulate failure on the Nth cursor.execute call during setup:
    # 1: INSERT scenarios, 2: executemany agents (uses executemany), etc.
    call_counter = {"n": 0}

    def execute_side_effect(*args, **kwargs):
        call_counter["n"] += 1
        if call_counter["n"] == fail_on_call_index:
            raise sqlite3.OperationalError(f"Simulated failure on execute #{fail_on_call_index}")
        return None

    mock_cursor.execute.side_effect = execute_side_effect
    mock_cursor.fetchone.return_value = None

    client = TestClient(app)
    with patch("app.api.sqlite3.connect", return_value=mock_connection):
        with pytest.raises(sqlite3.OperationalError, match="Simulated failure"):
            client.post(endpoint)

    mock_connection.rollback.assert_called_once()
    mock_connection.commit.assert_not_called()
    mock_connection.close.assert_called_once()


@pytest.mark.parametrize("endpoint", ["/api/simulate", "/api/resilience-analysis"])
@pytest.mark.parametrize("fail_index", [1, 2, 3])
def test_setup_execute_failures_rollback_and_close_connection(endpoint, fail_index):
    # 1 = scenarios insert, 2 = capabilities select, 3 = capabilities insert
    _assert_setup_failure_rolls_back_and_closes(endpoint, fail_index)


@pytest.mark.parametrize("endpoint", ["/api/simulate", "/api/resilience-analysis"])
@pytest.mark.parametrize("fail_on_executemany", [1, 2, 3, 4])
def test_setup_executemany_failures_rollback_and_close_connection(endpoint, fail_on_executemany):
    # 1 = agents insert, 2 = agent_capabilities, 3 = tools, 4 = agent_tools
    mock_connection = MagicMock()
    mock_cursor = mock_connection.cursor.return_value
    mock_cursor.fetchone.return_value = ("CAP-EXISTING",)
    counter = {"n": 0}

    def executemany_side_effect(*args, **kwargs):
        counter["n"] += 1
        if counter["n"] == fail_on_executemany:
            raise sqlite3.IntegrityError(f"Simulated executemany failure #{fail_on_executemany}")

    mock_cursor.executemany.side_effect = executemany_side_effect

    client = TestClient(app)
    with patch("app.api.sqlite3.connect", return_value=mock_connection):
        with pytest.raises(sqlite3.IntegrityError, match="Simulated executemany failure"):
            client.post(endpoint)

    mock_connection.rollback.assert_called_once()
    mock_connection.commit.assert_not_called()
    mock_connection.close.assert_called_once()


def test_attack_event_persistence_failure_does_not_keep_ghost_event_or_duplicate(isolated_db):
    conn = database.get_connection()
    try:
        conn.execute(
            "INSERT INTO scenarios (scenario_id, name, description, created_at, status) "
            "VALUES ('S-P7', 'Tx Test', 'desc', '', 'running')"
        )
        conn.execute(
            "INSERT INTO agents (agent_id, scenario_id, name) VALUES ('A-P7', 'S-P7', 'Agent')"
        )
        conn.commit()
    finally:
        conn.close()

    manager = AttackManager()

    # Attempt to save an event for a nonexistent agent -> FK failure
    with pytest.raises(sqlite3.IntegrityError):
        manager.record_event(
            event_type="CAPABILITY_ABUSE",
            agent_id="NONEXISTENT-AGENT",
            description="Should fail FK",
            severity="HIGH",
        )

    # Ghost event must not remain in memory, and counter must not advance
    assert manager.events == []
    assert manager.next_event_id == 1

    # Subsequent valid event succeeds with ATK-001 and no duplicates
    saved = manager.record_event(
        event_type="CAPABILITY_ABUSE",
        agent_id="A-P7",
        description="Valid event",
        severity="HIGH",
    )
    assert saved.event_id == "ATK-001"
    assert len(manager.events) == 1
    assert len(database.load_attack_events_from_database()) == 1


def test_database_helpers_close_connections_on_failure():
    mock_connection = MagicMock()
    mock_cursor = mock_connection.cursor.return_value
    mock_cursor.execute.side_effect = sqlite3.OperationalError("Query error")

    with patch("app.database.sqlite3.connect", return_value=mock_connection):
        with pytest.raises(sqlite3.OperationalError):
            database.get_agent_capabilities("A1")
        with pytest.raises(sqlite3.OperationalError):
            database.agent_has_tool("A1", "T1")
        with pytest.raises(sqlite3.OperationalError):
            database.save_event_dependency("P1", "C1", "ENABLES")
        with pytest.raises(sqlite3.OperationalError):
            database.get_event_dependencies()
        with pytest.raises(sqlite3.OperationalError):
            database.load_attack_events_from_database()
        with pytest.raises(sqlite3.OperationalError):
            database.get_saved_attack_paths()

    assert mock_connection.close.call_count == 6


def test_get_connection_preserves_timeout_and_foreign_keys(isolated_db):
    conn = database.get_connection()
    try:
        fk_enabled = conn.execute("PRAGMA foreign_keys").fetchone()[0]
        assert fk_enabled == 1
    finally:
        conn.close()

    with patch("app.database.sqlite3.connect") as mock_connect:
        mock_conn = mock_connect.return_value
        database.get_connection()
        mock_connect.assert_called_once_with(str(isolated_db), timeout=10)
        mock_conn.execute.assert_called_once_with("PRAGMA foreign_keys = ON")


def test_http_client_receives_500_when_status_update_fails(isolated_db):
    client = TestClient(app, raise_server_exceptions=False)

    with patch.object(
        api_module,
        "_update_scenario_status",
        side_effect=[sqlite3.OperationalError("Status write failed"), None],
    ):
        response = client.post("/api/simulate")

    assert response.status_code == 500
