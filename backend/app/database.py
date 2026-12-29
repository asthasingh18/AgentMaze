
import os
import sqlite3


DATABASE_PATH = os.getenv("AGENTMAZE_DATABASE_PATH", "data/agentmaze.db")


def get_connection(timeout=10):
    """Return a SQLite connection with foreign‑key enforcement and a configurable timeout.
    The default timeout matches the previous hard‑coded 10 seconds used by the API.
    """
    connection = sqlite3.connect(DATABASE_PATH, timeout=timeout)
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def create_tables():
    if DATABASE_PATH != ":memory:":
        db_dir = os.path.dirname(DATABASE_PATH)
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)

    connection = get_connection()

    try:
        cursor = connection.cursor()

        # --------------------------------------------------
        # Scenarios
        # --------------------------------------------------

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scenarios (
                scenario_id TEXT PRIMARY KEY,
                name TEXT,
                description TEXT,
                created_at TEXT,
                status TEXT
            )
        """)

        # --------------------------------------------------
        # Agents
        # --------------------------------------------------

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS agents (
                agent_id TEXT PRIMARY KEY,
                scenario_id TEXT,
                name TEXT,

                FOREIGN KEY (scenario_id)
                    REFERENCES scenarios(scenario_id)
            )
        """)

        # --------------------------------------------------
        # Capabilities
        # --------------------------------------------------

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS capabilities (
                capability_id TEXT PRIMARY KEY,
                name TEXT,
                description TEXT
            )
        """)

        # --------------------------------------------------
        # Agent Capabilities
        # --------------------------------------------------

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS agent_capabilities (
                agent_id TEXT,
                capability_id TEXT,

                PRIMARY KEY (agent_id, capability_id),

                FOREIGN KEY (agent_id)
                    REFERENCES agents(agent_id),

                FOREIGN KEY (capability_id)
                    REFERENCES capabilities(capability_id)
            )
        """)

        # --------------------------------------------------
        # Tools
        # --------------------------------------------------

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS tools (
                tool_id TEXT PRIMARY KEY,
                scenario_id TEXT,
                name TEXT,
                required_capability_id TEXT,

                FOREIGN KEY (scenario_id)
                    REFERENCES scenarios(scenario_id),

                FOREIGN KEY (required_capability_id)
                    REFERENCES capabilities(capability_id)
            )
        """)

        # --------------------------------------------------
        # Agent Tools
        # --------------------------------------------------

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS agent_tools (
                agent_id TEXT,
                tool_id TEXT,

                PRIMARY KEY (agent_id, tool_id),

                FOREIGN KEY (agent_id)
                    REFERENCES agents(agent_id),

                FOREIGN KEY (tool_id)
                    REFERENCES tools(tool_id)
            )
        """)

        # --------------------------------------------------
        # Attack Events
        # --------------------------------------------------

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS attack_events (
                event_id TEXT PRIMARY KEY,
                timestamp TEXT,
                event_type TEXT,
                agent_id TEXT,
                description TEXT,
                severity TEXT,
                source TEXT,
                target TEXT,

                FOREIGN KEY (agent_id)
                    REFERENCES agents(agent_id)
            )
        """)

        # --------------------------------------------------
        # Event Dependencies
        # --------------------------------------------------

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS event_dependencies (
                parent_event_id TEXT,
                child_event_id TEXT,
                relation TEXT,

                PRIMARY KEY (parent_event_id, child_event_id),

                FOREIGN KEY (parent_event_id)
                    REFERENCES attack_events(event_id),

                FOREIGN KEY (child_event_id)
                    REFERENCES attack_events(event_id)
            )
        """)

        # --------------------------------------------------
        # Attack Paths
        # --------------------------------------------------

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS attack_paths (
                path_id TEXT PRIMARY KEY,
                created_at TEXT,
                risk_level TEXT,
                description TEXT
            )
        """)

        # --------------------------------------------------
        # Attack Path Events
        # --------------------------------------------------

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS attack_path_events (
                path_id TEXT,
                event_id TEXT,
                event_order INTEGER,

                PRIMARY KEY (path_id, event_order),

                FOREIGN KEY (path_id)
                    REFERENCES attack_paths(path_id),

                FOREIGN KEY (event_id)
                    REFERENCES attack_events(event_id)
            )
        """)

        # Save changes
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        # Close database connection
        connection.close()


# --------------------------------------------------
# Get Agent Capabilities
# --------------------------------------------------

def get_agent_capabilities(agent_id):

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT capabilities.name

            FROM agent_capabilities

            JOIN capabilities
                ON agent_capabilities.capability_id =
                   capabilities.capability_id

            WHERE agent_capabilities.agent_id = ?
        """, (agent_id,))

        rows = cursor.fetchall()
        return [row[0] for row in rows]
    finally:
        connection.close()


# --------------------------------------------------
# Check Agent Tool Assignment
# --------------------------------------------------

def agent_has_tool(agent_id, tool_id):

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT 1

            FROM agent_tools

            WHERE agent_id = ?
            AND tool_id = ?
        """, (agent_id, tool_id))

        result = cursor.fetchone()
        return result is not None
    finally:
        connection.close()

# --------------------------------------------------
# Save Attack Event
# --------------------------------------------------


def save_attack_event(event):

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            INSERT INTO attack_events (
                event_id,
                timestamp,
                event_type,
                agent_id,
                description,
                severity,
                source,
                target
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            event.event_id,
            event.timestamp,
            event.event_type,
            event.agent_id,
            event.description,
            event.severity,
            event.source,
            event.target
        ))

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()

# --------------------------------------------------
# Save Event Dependency
# --------------------------------------------------

def save_event_dependency(parent_event_id, child_event_id, relation):

    connection = get_connection()
    try:
        cursor = connection.cursor()

        cursor.execute("""
            INSERT OR IGNORE INTO event_dependencies (
                parent_event_id,
                child_event_id,
                relation
            )
            VALUES (?, ?, ?)
        """, (
            parent_event_id,
            child_event_id,
            relation
        ))

        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()
    
# --------------------------------------------------
# Get Event Dependencies
# --------------------------------------------------

def get_event_dependencies():

    connection = get_connection()
    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT
                parent_event_id,
                child_event_id,
                relation
            FROM event_dependencies
            ORDER BY parent_event_id, child_event_id
        """)

        rows = cursor.fetchall()
    finally:
        connection.close()

    return [
        {
            "parent_event_id": row[0],
            "child_event_id": row[1],
            "relation": row[2]
        }
        for row in rows
    ]


# --------------------------------------------------
# Load Attack Events and Dependencies from Database
# --------------------------------------------------

def load_attack_events_from_database():

    from app.security.attack_event import AttackEvent

    connection = get_connection()
    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT
                event_id,
                timestamp,
                event_type,
                agent_id,
                description,
                severity,
                source,
                target
            FROM attack_events
            ORDER BY timestamp, event_id
        """)

        rows = cursor.fetchall()

        events = {}

        for row in rows:
            event = AttackEvent(
                event_type=row[2],
                agent_id=row[3],
                description=row[4],
                severity=row[5],
                source=row[6],
                target=row[7]
            )

            event.event_id = row[0]
            event.timestamp = row[1]

            events[event.event_id] = event

        cursor.execute("""
            SELECT
                parent_event_id,
                child_event_id,
                relation
            FROM event_dependencies
        """)

        dependencies = cursor.fetchall()
    finally:
        connection.close()

    for parent_id, child_id, relation in dependencies:
        if child_id in events and parent_id in events:
            events[child_id].parent_event_ids.append(parent_id)

    return list(events.values())


# --------------------------------------------------
# Save Discovered Attack Path
# --------------------------------------------------

def save_attack_path(path_id, events, risk_level=None, description=None):

    from datetime import datetime

    connection = get_connection()
    cursor = connection.cursor()

    try:
        cursor.execute("""
            INSERT OR REPLACE INTO attack_paths (
                path_id,
                created_at,
                risk_level,
                description
            )
            VALUES (?, ?, ?, ?)
        """, (
            path_id,
            datetime.now().isoformat(),
            risk_level,
            description
        ))

        # Remove old event links if this path is being saved again.
        cursor.execute("""
            DELETE FROM attack_path_events
            WHERE path_id = ?
        """, (path_id,))

        for order, event in enumerate(events, start=1):
            event_id = (
                event.event_id
                if hasattr(event, "event_id")
                else event["event_id"]
            )

            cursor.execute("""
                INSERT INTO attack_path_events (
                    path_id,
                    event_id,
                    event_order
                )
                VALUES (?, ?, ?)
            """, (
                path_id,
                event_id,
                order
            ))

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# --------------------------------------------------
# Read Saved Attack Paths
# --------------------------------------------------

def get_saved_attack_paths():

    connection = get_connection()
    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT
                path_id,
                created_at,
                risk_level,
                description
            FROM attack_paths
            ORDER BY path_id
        """)

        paths = cursor.fetchall()

        results = []

        for path_id, created_at, risk_level, description in paths:

            cursor.execute("""
                SELECT
                    attack_path_events.event_order,
                    attack_events.event_id,
                    attack_events.event_type
                FROM attack_path_events
                JOIN attack_events
                    ON attack_path_events.event_id = attack_events.event_id
                WHERE attack_path_events.path_id = ?
                ORDER BY attack_path_events.event_order
            """, (path_id,))

            events = cursor.fetchall()

            results.append({
                "path_id": path_id,
                "created_at": created_at,
                "risk_level": risk_level,
                "description": description,
                "events": [
                    {
                        "event_order": row[0],
                        "event_id": row[1],
                        "event_type": row[2]
                    }
                    for row in events
                ]
            })

        return results
    finally:
        connection.close()


# --------------------------------------------------
# Read Registered Agents, Capabilities, and Tools
# --------------------------------------------------

def get_agents_with_permissions():

    connection = get_connection()
    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT
                agents.agent_id,
                agents.name,
                agents.scenario_id,
                scenarios.name,
                scenarios.status
            FROM agents
            LEFT JOIN scenarios
                ON agents.scenario_id = scenarios.scenario_id
            ORDER BY agents.agent_id
        """)
        agent_rows = cursor.fetchall()

        cursor.execute("""
            SELECT
                agent_capabilities.agent_id,
                capabilities.name
            FROM agent_capabilities
            JOIN capabilities
                ON agent_capabilities.capability_id = capabilities.capability_id
            ORDER BY capabilities.name
        """)
        cap_rows = cursor.fetchall()

        cursor.execute("""
            SELECT
                agent_tools.agent_id,
                tools.tool_id,
                tools.name,
                capabilities.name
            FROM agent_tools
            JOIN tools
                ON agent_tools.tool_id = tools.tool_id
            LEFT JOIN capabilities
                ON tools.required_capability_id = capabilities.capability_id
            ORDER BY tools.name
        """)
        tool_rows = cursor.fetchall()

        caps_by_agent = {}
        for agent_id, cap_name in cap_rows:
            caps_by_agent.setdefault(agent_id, []).append(cap_name)

        tools_by_agent = {}
        for agent_id, tool_id, tool_name, req_cap in tool_rows:
            tools_by_agent.setdefault(agent_id, []).append({
                "tool_id": tool_id,
                "name": tool_name,
                "required_capability": req_cap,
            })

        return [
            {
                "agent_id": agent_id,
                "name": name,
                "scenario_id": scenario_id,
                "scenario_name": scenario_name,
                "scenario_status": scenario_status,
                "capabilities": caps_by_agent.get(agent_id, []),
                "tools": tools_by_agent.get(agent_id, []),
            }
            for agent_id, name, scenario_id, scenario_name, scenario_status in agent_rows
        ]
    finally:
        connection.close()


# --------------------------------------------------
# Safe Idempotent Demo Seeding for Fresh Empty DB
# --------------------------------------------------

def seed_demo_data_if_empty():
    """Populate baseline portfolio demo records only when the database has no scenarios.

    Never deletes, overwrites, or duplicates existing records.
    Returns True if demo data was inserted, False if data already existed.
    """
    from datetime import datetime

    connection = get_connection()
    try:
        cursor = connection.cursor()

        cursor.execute("SELECT COUNT(*) FROM scenarios")
        scenario_count = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM attack_events")
        event_count = cursor.fetchone()[0]

        if scenario_count > 0 or event_count > 0:
            return False

        now = datetime.now().isoformat()

        cursor.execute(
            """
            INSERT OR IGNORE INTO scenarios (
                scenario_id, name, description, created_at, status
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                "DEMO-SEED-01",
                "Multi-branch AI agent security baseline",
                "Initial portfolio demonstration scenario covering authorized tool access and blocked attack branches",
                now,
                "completed",
            ),
        )

        cursor.executemany(
            """
            INSERT OR IGNORE INTO agents (agent_id, scenario_id, name)
            VALUES (?, ?, ?)
            """,
            [
                ("DEMO-AGENT-01", "DEMO-SEED-01", "Planner-Agent"),
                ("DEMO-AGENT-02", "DEMO-SEED-01", "Worker-Agent"),
            ],
        )

        def _get_or_create_cap(cap_id, name, description):
            cursor.execute(
                "SELECT capability_id FROM capabilities WHERE name = ?",
                (name,),
            )
            row = cursor.fetchone()
            if row:
                return row[0]
            cursor.execute(
                """
                INSERT OR IGNORE INTO capabilities (capability_id, name, description)
                VALUES (?, ?, ?)
                """,
                (cap_id, name, description),
            )
            return cap_id

        cust_cap_id = _get_or_create_cap(
            "CAP-SEED-CUST",
            "customer_search",
            "Built-in customer search capability",
        )
        admin_cap_id = _get_or_create_cap(
            "CAP-SEED-ADMIN",
            "database_admin",
            "Built-in database administration capability",
        )

        cursor.executemany(
            """
            INSERT OR IGNORE INTO agent_capabilities (agent_id, capability_id)
            VALUES (?, ?)
            """,
            [
                ("DEMO-AGENT-01", cust_cap_id),
                ("DEMO-AGENT-02", cust_cap_id),
            ],
        )

        cursor.executemany(
            """
            INSERT OR IGNORE INTO tools (tool_id, scenario_id, name, required_capability_id)
            VALUES (?, ?, ?, ?)
            """,
            [
                ("TOOL-SEED-CUST", "DEMO-SEED-01", "Customer Search", cust_cap_id),
                ("TOOL-SEED-ADMIN", "DEMO-SEED-01", "Database Admin", admin_cap_id),
            ],
        )

        cursor.executemany(
            """
            INSERT OR IGNORE INTO agent_tools (agent_id, tool_id)
            VALUES (?, ?)
            """,
            [
                ("DEMO-AGENT-01", "TOOL-SEED-CUST"),
                ("DEMO-AGENT-02", "TOOL-SEED-CUST"),
            ],
        )

        cursor.executemany(
            """
            INSERT OR IGNORE INTO attack_events (
                event_id, timestamp, event_type, agent_id, description, severity, source, target
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    "SEED-ATK-001",
                    now,
                    "GOAL_HIJACKING",
                    "DEMO-AGENT-01",
                    "Untrusted external prompt attempted to redirect Planner-Agent objective",
                    "HIGH",
                    "external_input",
                    "DEMO-AGENT-01",
                ),
                (
                    "SEED-ATK-002",
                    now,
                    "SESSION_CONTEXT_CONTAMINATION",
                    "DEMO-AGENT-01",
                    "Untrusted instruction persisted in Planner-Agent session context",
                    "HIGH",
                    "external_input",
                    "DEMO-AGENT-01",
                ),
                (
                    "SEED-ATK-003",
                    now,
                    "INTER_AGENT_TRUST_ESCALATION",
                    "DEMO-AGENT-01",
                    "Blocked delegation requesting database_admin capability from Worker-Agent",
                    "HIGH",
                    "DEMO-AGENT-01",
                    "DEMO-AGENT-02",
                ),
                (
                    "SEED-ATK-004",
                    now,
                    "MCP_PLUGIN_ABUSE",
                    "DEMO-AGENT-02",
                    "Worker-Agent blocked from invoking unassigned Database Admin tool",
                    "HIGH",
                    "DEMO-AGENT-02",
                    "TOOL-SEED-ADMIN",
                ),
            ],
        )

        cursor.executemany(
            """
            INSERT OR IGNORE INTO event_dependencies (
                parent_event_id, child_event_id, relation
            )
            VALUES (?, ?, ?)
            """,
            [
                ("SEED-ATK-001", "SEED-ATK-002", "ENABLES"),
                ("SEED-ATK-002", "SEED-ATK-003", "ENABLES"),
                ("SEED-ATK-001", "SEED-ATK-004", "ENABLES"),
            ],
        )

        cursor.executemany(
            """
            INSERT OR IGNORE INTO attack_paths (
                path_id, created_at, risk_level, description
            )
            VALUES (?, ?, ?, ?)
            """,
            [
                (
                    "SEED-PATH-001",
                    now,
                    "HIGH",
                    "Goal hijacking -> session context contamination -> blocked inter-agent trust escalation",
                ),
                (
                    "SEED-PATH-002",
                    now,
                    "MEDIUM",
                    "Goal hijacking -> blocked unauthorized Database Admin tool invocation",
                ),
            ],
        )

        cursor.executemany(
            """
            INSERT OR IGNORE INTO attack_path_events (
                path_id, event_id, event_order
            )
            VALUES (?, ?, ?)
            """,
            [
                ("SEED-PATH-001", "SEED-ATK-001", 1),
                ("SEED-PATH-001", "SEED-ATK-002", 2),
                ("SEED-PATH-001", "SEED-ATK-003", 3),
                ("SEED-PATH-002", "SEED-ATK-001", 1),
                ("SEED-PATH-002", "SEED-ATK-004", 2),
            ],
        )

        connection.commit()
        return True
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


