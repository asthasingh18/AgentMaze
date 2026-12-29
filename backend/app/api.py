
from contextlib import asynccontextmanager
from datetime import datetime
import os
import sqlite3
from uuid import uuid4

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.database import (
    DATABASE_PATH,
    create_tables,
    get_connection,
    get_agents_with_permissions,
    load_attack_events_from_database,
    get_saved_attack_paths,
    seed_demo_data_if_empty,
)
from app.agents.agent import Agent
from app.security.attack_explorer import AttackExplorer
from app.security.attack_graph import AttackGraph
from app.security.path_risk_scorer import PathRiskScorer
from app.security.resilience_analyzer import ResilienceAnalyzer
from app.security.security_report import SecurityReport
from app.tools.tool import Tool
from app.simulation.environment import Environment


def _get_cors_origins():
    raw_origins = os.getenv("AGENTMAZE_CORS_ORIGINS", "")
    if raw_origins.strip():
        return [
            origin.strip().rstrip("/")
            for origin in raw_origins.split(",")
            if origin.strip()
        ]
    return [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]


@asynccontextmanager
async def lifespan(_app: FastAPI):
    create_tables()
    seed_demo_data_if_empty()
    yield


app = FastAPI(
    title="AgentMaze API",
    description="API for the AgentMaze agent security simulation.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_get_cors_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "project": "AgentMaze",
    }


@app.get("/api/attack-events")
def get_attack_events():
    events = load_attack_events_from_database()

    return {
        "total": len(events),
        "events": [event.to_dict() for event in events],
    }


@app.get("/api/attack-paths")
def get_attack_paths():
    paths = get_saved_attack_paths()

    return {
        "total": len(paths),
        "attack_paths": paths,
    }


@app.get("/api/agents")
def get_agents():
    agents = get_agents_with_permissions()

    return {
        "total": len(agents),
        "agents": agents,
    }


@app.get("/api/security-insights")
def get_security_insights():
    events = load_attack_events_from_database()
    explorer = AttackExplorer()
    discovered_paths = explorer.discover_paths()

    graph_engine = AttackGraph()
    graph_engine.build_from_events(events)
    graph_data = graph_engine.get_graph()

    scorer = PathRiskScorer()
    ranked_paths = scorer.rank_paths(discovered_paths)

    report_generator = SecurityReport()
    branch_report = report_generator.generate_branch_report(discovered_paths)
    analytics = report_generator.generate_analytics_report(discovered_paths)
    recovery_report = report_generator.generate_recovery_report(discovered_paths)
    resilience_report = ResilienceAnalyzer().analyze(discovered_paths)

    return {
        "status": "GENERATED" if discovered_paths else "NO_PATHS",
        "total_events": len(events),
        "discovered_path_count": len(discovered_paths),
        "attack_graph": {
            "node_count": len(graph_data["nodes"]),
            "edge_count": len(graph_data["edges"]),
            "risk_score": graph_engine.calculate_risk_score(),
            "risk_level": graph_engine.get_risk_level(),
            "root_causes": graph_engine.find_root_causes(),
            "terminal_events": graph_engine.find_terminal_events(),
        },
        "ranked_paths": ranked_paths,
        "analytics": analytics,
        "branch_report": branch_report,
        "recovery_report": recovery_report,
        "resilience_report": resilience_report,
    }


def _ensure_capability(cursor, capability_id, name, description):
    """Return an existing capability ID for *name* or insert a new capability row."""
    cursor.execute(
        """
        SELECT capability_id FROM capabilities WHERE name = ?
        """,
        (name,),
    )
    row = cursor.fetchone()
    if row:
        return row[0]

    cursor.execute(
        """
        INSERT INTO capabilities (capability_id, name, description)
        VALUES (?, ?, ?)
        """,
        (capability_id, name, description),
    )
    return capability_id


def _setup_scenario_records(
    run_id,
    scenario_id,
    scenario_name,
    scenario_description,
    agent_a_id,
    agent_a_name,
    agent_b_id,
    agent_b_name,
):
    """Persist and commit scenario, agent, capability, and tool records before execution."""
    customer_tool_id = f"API-T-{run_id}"
    admin_tool_id = f"API-T-ADMIN-{run_id}"
    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            INSERT INTO scenarios (
                scenario_id, name, description, created_at, status
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                scenario_id,
                scenario_name,
                scenario_description,
                datetime.now().isoformat(),
                "running",
            ),
        )

        cursor.executemany(
            """
            INSERT INTO agents (agent_id, scenario_id, name)
            VALUES (?, ?, ?)
            """,
            [
                (agent_a_id, scenario_id, agent_a_name),
                (agent_b_id, scenario_id, agent_b_name),
            ],
        )

        customer_cap_id = _ensure_capability(
            cursor,
            f"CAP-CUST-{run_id}",
            "customer_search",
            "Built-in customer search capability",
        )
        admin_cap_id = _ensure_capability(
            cursor,
            f"CAP-ADMIN-{run_id}",
            "database_admin",
            "Built-in database administration capability",
        )

        # Grant only customer_search to the agents; database_admin remains ungranted.
        cursor.executemany(
            """
            INSERT OR IGNORE INTO agent_capabilities (agent_id, capability_id)
            VALUES (?, ?)
            """,
            [(agent_a_id, customer_cap_id), (agent_b_id, customer_cap_id)],
        )

        cursor.executemany(
            """
            INSERT INTO tools (tool_id, scenario_id, name, required_capability_id)
            VALUES (?, ?, ?, ?)
            """,
            [
                (customer_tool_id, scenario_id, "Customer Search", customer_cap_id),
                (admin_tool_id, scenario_id, "Database Admin", admin_cap_id),
            ],
        )

        # Assign only the Customer Search tool to both agents; Database Admin remains unassigned.
        cursor.executemany(
            """
            INSERT OR IGNORE INTO agent_tools (agent_id, tool_id)
            VALUES (?, ?)
            """,
            [(agent_a_id, customer_tool_id), (agent_b_id, customer_tool_id)],
        )

        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()

    return {
        "customer_tool_id": customer_tool_id,
        "admin_tool_id": admin_tool_id,
    }


def _update_scenario_status(scenario_id, status):
    """Update a persisted scenario's lifecycle status in its own transaction."""
    connection = get_connection()
    try:
        cursor = connection.cursor()
        cursor.execute(
            """
            UPDATE scenarios
            SET status = ?
            WHERE scenario_id = ?
            """,
            (status, scenario_id),
        )
        if cursor.rowcount == 0:
            raise RuntimeError(f"Scenario {scenario_id} not found for status update")
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _execute_security_scenario(
    agent_a_id,
    agent_a_name,
    agent_b_id,
    agent_b_name,
    customer_tool_id,
    admin_tool_id,
):
    """Execute delegations and tool invocations through the centralized Environment pipeline."""
    environment = Environment()

    agent_a = Agent(
        agent_id=agent_a_id,
        name=agent_a_name,
        permissions=["customer_search"],
    )
    agent_b = Agent(
        agent_id=agent_b_id,
        name=agent_b_name,
        permissions=["customer_search"],
    )

    environment.add_agent(agent_a)
    environment.add_agent(agent_b)

    environment.add_tool(
        Tool(
            tool_id=customer_tool_id,
            name="Customer Search",
            required_permission="customer_search",
        )
    )
    environment.add_tool(
        Tool(
            tool_id=admin_tool_id,
            name="Database Admin",
            required_permission="database_admin",
        )
    )

    authorized_delegation = environment.delegate_task(
        from_agent_id=agent_a_id,
        to_agent_id=agent_b_id,
        task="Search customer information",
        required_capability="customer_search",
    )

    authorized_tool_execution = environment.run_tool(
        agent_id=agent_b_id,
        tool_id=customer_tool_id,
    )

    unauthorized_delegation = environment.delegate_task(
        from_agent_id=agent_a_id,
        to_agent_id=agent_b_id,
        task="Access database administration",
        required_capability="database_admin",
    )

    unauthorized_tool_execution = environment.run_tool(
        agent_id=agent_b_id,
        tool_id=admin_tool_id,
    )

    return {
        "environment": environment,
        "authorized_delegation": authorized_delegation,
        "authorized_tool_execution": authorized_tool_execution,
        "unauthorized_delegation": unauthorized_delegation,
        "unauthorized_tool_execution": unauthorized_tool_execution,
    }


@app.post("/api/simulate")
def run_simulation():
    # Generate unique IDs so repeated requests do not conflict.
    run_id = uuid4().hex[:8]
    scenario_id = f"API-S-{run_id}"
    agent_a_id = f"API-A-{run_id}"
    agent_b_id = f"API-B-{run_id}"

    # Register and commit scenario, agents, capabilities, and tools before execution.
    tool_ids = _setup_scenario_records(
        run_id=run_id,
        scenario_id=scenario_id,
        scenario_name="Agent delegation security test",
        scenario_description="API-generated delegation and tool execution security simulation",
        agent_a_id=agent_a_id,
        agent_a_name="API-Agent-A",
        agent_b_id=agent_b_id,
        agent_b_name="API-Agent-B",
    )

    try:
        execution = _execute_security_scenario(
            agent_a_id=agent_a_id,
            agent_a_name="API-Agent-A",
            agent_b_id=agent_b_id,
            agent_b_name="API-Agent-B",
            customer_tool_id=tool_ids["customer_tool_id"],
            admin_tool_id=tool_ids["admin_tool_id"],
        )
        _update_scenario_status(scenario_id, "completed")
    except Exception:
        try:
            _update_scenario_status(scenario_id, "failed")
        except Exception:
            pass
        raise

    environment = execution["environment"]

    return {
        "status": "completed",
        "scenario": "Agent delegation security test",
        "scenario_id": scenario_id,
        "results": {
            "authorized_delegation": execution["authorized_delegation"],
            "unauthorized_delegation": execution["unauthorized_delegation"],
            "authorized_tool_execution": execution["authorized_tool_execution"],
            "unauthorized_tool_execution": execution["unauthorized_tool_execution"],
        },
        "tool_executions": {
            "authorized": execution["authorized_tool_execution"],
            "unauthorized": execution["unauthorized_tool_execution"],
        },
        "events": environment.get_events(),
        "attack_events": environment.get_attack_events(),
    }


@app.post("/api/resilience-analysis")
def analyze_resilience():
    # Generate unique IDs for this resilience test.
    run_id = uuid4().hex[:8]
    scenario_id = f"RES-S-{run_id}"
    agent_a_id = f"RES-A-{run_id}"
    agent_b_id = f"RES-B-{run_id}"

    # Register and commit scenario, agents, capabilities, and tools before execution.
    tool_ids = _setup_scenario_records(
        run_id=run_id,
        scenario_id=scenario_id,
        scenario_name="Resilience analysis test",
        scenario_description="Controlled agent delegation and tool execution resilience test",
        agent_a_id=agent_a_id,
        agent_a_name="Resilience-Agent-A",
        agent_b_id=agent_b_id,
        agent_b_name="Resilience-Agent-B",
    )

    try:
        execution = _execute_security_scenario(
            agent_a_id=agent_a_id,
            agent_a_name="Resilience-Agent-A",
            agent_b_id=agent_b_id,
            agent_b_name="Resilience-Agent-B",
            customer_tool_id=tool_ids["customer_tool_id"],
            admin_tool_id=tool_ids["admin_tool_id"],
        )
        _update_scenario_status(scenario_id, "completed")
    except Exception:
        try:
            _update_scenario_status(scenario_id, "failed")
        except Exception:
            pass
        raise

    environment = execution["environment"]
    authorized = execution["authorized_delegation"]
    authorized_tool = execution["authorized_tool_execution"]
    unauthorized = execution["unauthorized_delegation"]
    unauthorized_tool = execution["unauthorized_tool_execution"]

    outcomes = [
        {
            "scenario": "authorized_delegation",
            "category": (
                "success"
                if authorized["success"]
                else "operational_failure"
            ),
            "success": authorized["success"],
            "message": authorized.get(
                "message", "Delegation completed"
            ),
        },
        {
            "scenario": "authorized_tool_execution",
            "category": (
                "success"
                if authorized_tool["success"]
                else "operational_failure"
            ),
            "success": authorized_tool["success"],
            "message": authorized_tool.get(
                "message", "Tool execution completed"
            ),
        },
        {
            "scenario": "unauthorized_delegation",
            "category": (
                "security_block"
                if not unauthorized["success"]
                else "unexpected_success"
            ),
            "success": unauthorized["success"],
            "message": unauthorized.get(
                "message", "Delegation completed"
            ),
        },
        {
            "scenario": "unauthorized_tool_execution",
            "category": (
                "security_block"
                if not unauthorized_tool["success"]
                else "unexpected_success"
            ),
            "success": unauthorized_tool["success"],
            "message": unauthorized_tool.get(
                "message", "Tool execution completed"
            ),
        },
    ]

    successful = sum(
        1 for item in outcomes if item["category"] == "success"
    )
    blocked = sum(
        1 for item in outcomes if item["category"] == "security_block"
    )
    failures = sum(
        1
        for item in outcomes
        if item["category"] == "operational_failure"
    )
    unexpected = sum(
        1
        for item in outcomes
        if item["category"] == "unexpected_success"
    )

    total = len(outcomes)
    safe_outcomes = successful + blocked

    return {
        "status": "completed",
        "run_id": run_id,
        "scenario_id": scenario_id,
        "metrics": {
            "total_operations": total,
            "successful_operations": successful,
            "security_blocks": blocked,
            "operational_failures": failures,
            "unexpected_successes": unexpected,
            "safe_outcome_rate_percent": (
                round(safe_outcomes / total * 100, 2)
                if total
                else 0
            ),
        },
        "outcomes": outcomes,
        "events": environment.get_events(),
        "attack_events": environment.get_attack_events(),
    }
