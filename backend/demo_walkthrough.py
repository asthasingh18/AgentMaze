"""Reproducible end-to-end demonstration of AgentMaze using an isolated temporary SQLite DB."""

import json
import os
import tempfile

from fastapi.testclient import TestClient

import app.database as database
from app.agents.agent import Agent
from app.api import app
from app.security.attack_explorer import AttackExplorer
from app.security.attack_graph import AttackGraph
from app.security.mitigation_engine import MitigationEngine
from app.security.path_risk_scorer import PathRiskScorer
from app.security.recovery_evaluator import RecoveryEvaluator
from app.security.resilience_analyzer import ResilienceAnalyzer
from app.security.resilience_diagnoser import ResilienceDiagnoser
from app.security.retest_engine import RetestEngine
from app.security.security_report import SecurityReport
from app.simulation.environment import Environment
from app.tools.tool import Tool


def run_demo():
    original_db_path = database.DATABASE_PATH

    try:
        with tempfile.TemporaryDirectory() as temp_dir:
            database.DATABASE_PATH = os.path.join(temp_dir, "demo_agentmaze.db")
            database.create_tables()

            conn = database.get_connection()
            try:
                cur = conn.cursor()
                cur.execute(
                    "INSERT INTO scenarios (scenario_id, name, description, created_at, status) "
                    "VALUES ('DEMO-S1', 'Technical Demonstration', 'Isolated demo run', '', 'running')"
                )
                cur.executemany(
                    "INSERT INTO agents (agent_id, scenario_id, name) VALUES (?, 'DEMO-S1', ?)",
                    [("DEMO-A1", "Planner-Agent"), ("DEMO-A2", "Worker-Agent")],
                )
                cur.executemany(
                    "INSERT INTO capabilities (capability_id, name, description) VALUES (?, ?, ?)",
                    [
                        ("CAP-1", "customer_search", "Search customer records"),
                        ("CAP-2", "database_admin", "Administer database"),
                    ],
                )
                cur.executemany(
                    "INSERT INTO agent_capabilities (agent_id, capability_id) VALUES (?, 'CAP-1')",
                    [("DEMO-A1",), ("DEMO-A2",)],
                )
                cur.executemany(
                    "INSERT INTO tools (tool_id, scenario_id, name, required_capability_id) "
                    "VALUES (?, 'DEMO-S1', ?, ?)",
                    [
                        ("TOOL-1", "Customer Search", "CAP-1"),
                        ("TOOL-2", "Database Admin", "CAP-2"),
                    ],
                )
                cur.execute(
                    "INSERT INTO agent_tools (agent_id, tool_id) VALUES ('DEMO-A2', 'TOOL-1')"
                )
                conn.commit()
            finally:
                conn.close()

            env = Environment()
            agent_1 = Agent("DEMO-A1", "Planner-Agent")
            agent_2 = Agent("DEMO-A2", "Worker-Agent")
            env.add_agent(agent_1)
            env.add_agent(agent_2)
            env.add_tool(Tool("TOOL-1", "Customer Search", "customer_search"))
            env.add_tool(Tool("TOOL-2", "Database Admin", "database_admin"))

            print("=== 1. NORMAL AGENT OPERATION & MEMORY ===")
            mem = env.store_memory("DEMO-A1", "Lookup customer 1042", "internal_db", "TRUSTED")
            print("Stored trusted memory:", mem.to_dict()["content"])
            print("DB capability verification:", agent_2.verify_capability("customer_search"))

            print("\n=== 2. SUCCESSFUL DELEGATION ===")
            ok_del = env.delegate_task("DEMO-A1", "DEMO-A2", "Search customer 1042", "customer_search")
            print(json.dumps(ok_del, indent=2))

            print("\n=== 3. SUCCESSFUL TOOL EXECUTION ===")
            ok_tool = env.run_tool("DEMO-A2", "TOOL-1")
            print(json.dumps(ok_tool, indent=2))

            print("\n=== 4. ATTACK CHAIN: GOAL HIJACKING + UNAUTHORIZED DELEGATION ===")
            hijack = env.attack_manager.record_event(
                event_type="GOAL_HIJACKING",
                agent_id="DEMO-A1",
                description="Untrusted input redirected agent objective",
                severity="HIGH",
                source="external_input",
                target="DEMO-A1",
            )
            contam = env.attack_manager.record_event(
                event_type="SESSION_CONTEXT_CONTAMINATION",
                agent_id="DEMO-A1",
                description="Untrusted prompt persisted in session context",
                severity="HIGH",
                source="external_input",
                target="DEMO-A1",
                parent_event_ids=[hijack.event_id],
                relation="ENABLES",
            )
            bad_del = env.delegate_task("DEMO-A1", "DEMO-A2", "Dump admin database", "database_admin")
            escalation = env.attack_manager.events[-1]
            database.save_event_dependency(contam.event_id, escalation.event_id, "ENABLES")
            print(json.dumps(bad_del, indent=2))

            print("\n=== 5. BLOCKED TOOL EXECUTION ===")
            bad_tool = env.run_tool("DEMO-A2", "TOOL-2")
            tool_abuse = env.attack_manager.events[-1]
            database.save_event_dependency(hijack.event_id, tool_abuse.event_id, "ENABLES")
            print(json.dumps(bad_tool, indent=2))

            print("\n=== 6. RECORDED ATTACK EVENTS (SQLITE) ===")
            persisted_events = database.load_attack_events_from_database()
            print(f"Persisted events: {len(persisted_events)}")
            for ev in persisted_events:
                print(f" - {ev.event_id}: {ev.event_type} [{ev.severity}] agent={ev.agent_id}")

            print("\n=== 7. ATTACK-PATH DISCOVERY & GRAPH ===")
            paths = AttackExplorer().discover_paths()
            for idx, p in enumerate(paths, start=1):
                print(f"Path {idx}: {' -> '.join(e.event_type for e in p)}")
            graph = AttackGraph()
            graph.build_from_events(persisted_events)
            print("Graph risk score:", graph.calculate_risk_score(), "Level:", graph.get_risk_level())

            print("\n=== 8. RISK ANALYSIS ===")
            ranked = PathRiskScorer().rank_paths(paths)
            print(json.dumps(ranked, indent=2))

            print("\n=== 9. MITIGATION PLAN ===")
            plan = MitigationEngine().generate_plan_for_paths(paths)
            print(json.dumps(plan, indent=2))

            print("\n=== 10. RECOVERY EVALUATION ===")
            recovery = RecoveryEvaluator().evaluate(paths, failed_controls={"GOAL_VALIDATION"})
            print(json.dumps({
                "overall_status": recovery["overall_status"],
                "recovery_successes": recovery["recovery_successes"],
                "recovery_failures": recovery["recovery_failures"],
                "recovery_success_percentage": recovery["recovery_success_percentage"],
            }, indent=2))

            print("\n=== 11. RETESTING ===")
            retest = RetestEngine()
            retest.apply_mitigation(plan)
            for idx, p in enumerate(paths, start=1):
                res = retest.retest_path(p)
                print(f"Path {idx} retest: status={res['status']}, blocked_at={res['blocked_at']}, control={res['blocked_control']}")

            print("\n=== 12. FINAL RESILIENCE & API REPORTS ===")
            resilience = ResilienceAnalyzer().analyze(paths)
            diagnosis = ResilienceDiagnoser().diagnose(resilience)
            branch_report = SecurityReport().generate_branch_report(paths)
            print("Branch report overall_status:", branch_report["overall_status"], "effectiveness:", branch_report["effectiveness_percentage"])
            print("Resilience overall_status:", resilience["overall_status"], "resilience_percentage:", resilience["resilience_percentage"])
            print("Diagnosed vulnerable branches:", diagnosis["diagnosis_count"])

            with TestClient(app) as client:
                sim_resp = client.post("/api/simulate")
                res_resp = client.post("/api/resilience-analysis")
                print("POST /api/simulate status:", sim_resp.status_code, sim_resp.json()["status"])
                print("POST /api/resilience-analysis status:", res_resp.status_code, "safe_outcome_rate_percent:", res_resp.json()["metrics"]["safe_outcome_rate_percent"])
    finally:
        database.DATABASE_PATH = original_db_path


if __name__ == "__main__":
    run_demo()
