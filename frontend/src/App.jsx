
import { useEffect, useState } from "react";
import "./App.css";

const API_BASE_URL = (
  import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000"
).replace(/\/+$/, "");

const features = [
  {
    number: "01",
    title: "Attack Path Discovery",
    description:
      "Trace how AI agents can be manipulated, identify root causes, and explore attack sequences.",
    icon: "⌘",
  },
  {
    number: "02",
    title: "Security Testing",
    description:
      "Evaluate agent permissions, tool access, and security controls in a controlled environment.",
    icon: "⛨",
  },
  {
    number: "03",
    title: "Mitigation Analysis",
    description:
      "Apply security controls and retest attack paths to understand their effectiveness.",
    icon: "◇",
  },
  {
    number: "04",
    title: "Resilience Assessment",
    description:
      "Analyze recovery behavior and identify attack branches that need further investigation.",
    icon: "↗",
  },
];

const severityOptions = [
  "ALL",
  "CRITICAL",
  "HIGH",
  "MEDIUM",
  "LOW",
  "INFO",
];

function App() {
  const [apiStatus, setApiStatus] = useState("checking");

  const [attackEvents, setAttackEvents] = useState([]);
  const [attackEventsTotal, setAttackEventsTotal] = useState(0);
  const [attackPaths, setAttackPaths] = useState([]);
  const [agents, setAgents] = useState([]);
  const [securityInsights, setSecurityInsights] = useState(null);

  const [securityLoading, setSecurityLoading] = useState(true);
  const [securityError, setSecurityError] = useState("");
  const [severityFilter, setSeverityFilter] = useState("ALL");
  const [eventSearch, setEventSearch] = useState("");
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [selectedPath, setSelectedPath] = useState(null);

  // Simulation Controls state
  const [simulationLoading, setSimulationLoading] = useState(false);
  const [simulationError, setSimulationError] = useState("");
  const [simulationResult, setSimulationResult] = useState(null);

  const [resilienceLoading, setResilienceLoading] = useState(false);
  const [resilienceError, setResilienceError] = useState("");
  const [resilienceData, setResilienceData] = useState(null);


  // Check backend connectivity with automatic wake-up retries (for free-tier cold starts).
  useEffect(() => {
    let isMounted = true;
    let retryTimer = null;
    const MAX_ATTEMPTS = 8;
    const RETRY_DELAY_MS = 5000;
    const HEALTH_TIMEOUT_MS = 8000;

    async function checkApi(attempt = 1) {
      const controller = new AbortController();
      const timeoutId = setTimeout(
        () => controller.abort(),
        HEALTH_TIMEOUT_MS
      );

      try {
        const response = await fetch(`${API_BASE_URL}/health`, {
          signal: controller.signal,
        });

        if (!response.ok) {
          throw new Error("API unavailable");
        }

        const data = await response.json();

        if (!isMounted) return;

        if (data.status === "healthy") {
          setApiStatus("connected");
          return;
        }
        throw new Error("API unhealthy");
      } catch {
        if (!isMounted) return;

        if (attempt < MAX_ATTEMPTS) {
          setApiStatus("waking");
          retryTimer = setTimeout(
            () => checkApi(attempt + 1),
            RETRY_DELAY_MS
          );
        } else {
          setApiStatus("offline");
        }
      } finally {
        clearTimeout(timeoutId);
      }
    }

    checkApi();

    return () => {
      isMounted = false;
      if (retryTimer) {
        clearTimeout(retryTimer);
      }
    };
  }, []);

  // Reusable loader for attack events, paths, agents, and security insights.
  // Called on initial load and after a simulation or resilience run completes.
  async function refreshSecurityData() {
    const [
      eventsResponse,
      pathsResponse,
      agentsResponse,
      insightsResponse,
    ] = await Promise.all([
      fetch(`${API_BASE_URL}/api/attack-events`),
      fetch(`${API_BASE_URL}/api/attack-paths`),
      fetch(`${API_BASE_URL}/api/agents`),
      fetch(`${API_BASE_URL}/api/security-insights`),
    ]);

    if (
      !eventsResponse.ok ||
      !pathsResponse.ok ||
      !agentsResponse.ok ||
      !insightsResponse.ok
    ) {
      throw new Error("Unable to load security data.");
    }

    const [eventsData, pathsData, agentsData, insightsData] =
      await Promise.all([
        eventsResponse.json(),
        pathsResponse.json(),
        agentsResponse.json(),
        insightsResponse.json(),
      ]);

    const events = Array.isArray(eventsData)
      ? eventsData
      : eventsData.events ?? eventsData.attack_events ?? [];

    const paths = Array.isArray(pathsData)
      ? pathsData
      : pathsData.attack_paths ?? pathsData.paths ?? [];

    const agentList = Array.isArray(agentsData?.agents)
      ? agentsData.agents
      : [];

    setAttackEvents(events);

    setAttackEventsTotal(
      typeof eventsData.total === "number"
        ? eventsData.total
        : events.length
    );

    setAttackPaths(paths);
    setAgents(agentList);
    setSecurityInsights(insightsData);
    setSecurityError("");
  }

  // Load existing security data once backend is connected, or show waking/offline state.
  useEffect(() => {
    let isMounted = true;

    async function loadInitialSecurityData() {
      if (apiStatus === "checking" || apiStatus === "waking") {
        setSecurityLoading(true);
        setSecurityError("");
        return;
      }

      if (apiStatus === "offline") {
        setSecurityLoading(false);
        setSecurityError(
          "Could not load security data. Please check the backend and retry."
        );
        return;
      }

      try {
        await refreshSecurityData();
      } catch {
        if (isMounted) {
          setSecurityError(
            "Could not load security data. Please check the backend and retry."
          );
        }
      } finally {
        if (isMounted) {
          setSecurityLoading(false);
        }
      }
    }

    loadInitialSecurityData();

    return () => {
      isMounted = false;
    };
  }, [apiStatus]);

  // Run the backend's existing simulation endpoint.
  async function handleRunSimulation() {
    setSimulationLoading(true);
    setSimulationError("");
    setSimulationResult(null);

    try {
      const response = await fetch(`${API_BASE_URL}/api/simulate`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
      });

      const responseText = await response.text();
      let result;

      try {
        result = responseText ? JSON.parse(responseText) : {};
      } catch {
        throw new Error(
          "The simulation API returned an unreadable response."
        );
      }

      if (!response.ok) {
        throw new Error(
          result.detail ??
            result.message ??
            `Simulation failed with status ${response.status}.`
        );
      }

      setSimulationResult(result);

      // Refresh dashboard data after a successful simulation.
      try {
        await refreshSecurityData();
      } catch {
        setSimulationError(
          "The simulation completed, but the dashboard could not refresh. Use the retry button below to reload the data."
        );
      }
    } catch (error) {
      setSimulationError(
        error instanceof Error
          ? error.message
          : "Unable to run the simulation. Check that the backend is running."
      );
    } finally {
      setSimulationLoading(false);
    }
  }

  
const handleRunResilienceAnalysis = async () => {
  setResilienceLoading(true);
  setResilienceError("");
  setResilienceData(null);

  try {
    const response = await fetch(
      `${API_BASE_URL}/api/resilience-analysis`,
      {
        method: "POST",
      }
    );

    const responseText = await response.text();
    let data;
    try {
      data = responseText ? JSON.parse(responseText) : {};
    } catch {
      throw new Error("The resilience API returned an unreadable response.");
    }

    if (!response.ok) {
      throw new Error(
        data.detail ??
          data.message ??
          `Request failed with status ${response.status}`
      );
    }

    setResilienceData(data);

    try {
      await refreshSecurityData();
    } catch {
      setResilienceError(
        "Resilience analysis completed, but dashboard data could not refresh."
      );
    }
  } catch (error) {
    setResilienceError(
      error instanceof Error
        ? error.message
        : "Unable to run resilience analysis."
    );
  } finally {
    setResilienceLoading(false);
  }
};


  // Manually retry backend health and security data refresh.
  async function handleRefreshSecurityData() {
    setSecurityLoading(true);
    setSecurityError("");

    try {
      const healthResponse = await fetch(`${API_BASE_URL}/health`);
      if (healthResponse.ok) {
        const healthData = await healthResponse.json();
        if (healthData.status === "healthy") {
          setApiStatus("connected");
        }
      }
      await refreshSecurityData();
      setApiStatus("connected");
      setSimulationError("");
    } catch {
      setSecurityError(
        "Could not refresh security data. Please check the backend and retry."
      );
    } finally {
      setSecurityLoading(false);
    }
  }

  const [currentPage, setCurrentPage] = useState(1);

  // Filter events by severity and search term.
  const filteredEvents = attackEvents.filter((event) => {
    const matchesSeverity =
      severityFilter === "ALL" ||
      String(event.severity ?? "").toUpperCase() === severityFilter;

    const searchTerm = eventSearch.trim().toLowerCase();

    const matchesSearch =
      !searchTerm ||
      [
        event.event_id,
        event.event_type,
        event.agent_id,
        event.description,
      ].some((value) =>
        String(value ?? "").toLowerCase().includes(searchTerm)
      );

    return matchesSeverity && matchesSearch;
  });

  const EVENTS_PER_PAGE = 5;

  const totalPages = Math.max(
    1,
    Math.ceil(filteredEvents.length / EVENTS_PER_PAGE)
  );

  const displayedEvents = filteredEvents.slice(
    (currentPage - 1) * EVENTS_PER_PAGE,
    currentPage * EVENTS_PER_PAGE
  );

  const severityLevels = [
    { label: "Critical", key: "CRITICAL" },
    { label: "High", key: "HIGH" },
    { label: "Medium", key: "MEDIUM" },
    { label: "Low", key: "LOW" },
    { label: "Info", key: "INFO" },
  ];

  const severityCounts = attackEvents.reduce((counts, event) => {
    const severity = String(
      event.severity ?? "UNKNOWN"
    ).toUpperCase();

    counts[severity] = (counts[severity] ?? 0) + 1;
    return counts;
  }, {});

  const criticalAlerts = severityCounts.CRITICAL ?? 0;
  const highRiskEvents = severityCounts.HIGH ?? 0;

  const otherEvents =
    (severityCounts.MEDIUM ?? 0) +
    (severityCounts.LOW ?? 0) +
    (severityCounts.INFO ?? 0);

  const maxSeverityCount = Math.max(
    1,
    ...severityLevels.map((level) => severityCounts[level.key] ?? 0)
  );

  // Prepare events for the selected attack path.
  const selectedPathEvents = Array.isArray(selectedPath?.events)
    ? [...selectedPath.events]
        .filter((event) => event && typeof event === "object")
        .sort((a, b) => {
          const orderA = Number(a.event_order ?? 0);
          const orderB = Number(b.event_order ?? 0);
          return orderA - orderB;
        })
    : [];

  const attackPathAnalysis = (() => {
    const events = selectedPathEvents;

    const eventTypes = events.map((event) =>
      String(event.event_type ?? "UNKNOWN").toUpperCase()
    );

    const uniqueEventTypes = [...new Set(eventTypes)];

    const risk = String(
      selectedPath?.risk_level ?? "UNKNOWN"
    ).toUpperCase();

    let riskExplanation =
      "The recorded path does not provide enough information to interpret its risk level.";

    if (risk === "CRITICAL") {
      riskExplanation =
        "The path is marked Critical by the existing system. Review the recorded sequence and affected capabilities.";
    } else if (risk === "HIGH") {
      riskExplanation =
        "The path is marked High by the existing system. Review the event sequence for possible security boundary violations.";
    } else if (risk === "MEDIUM") {
      riskExplanation =
        "The path is marked Medium by the existing system. Review the recorded events to understand the potential impact.";
    } else if (risk === "LOW") {
      riskExplanation =
        "The path is marked Low by the existing system. Review the recorded sequence and its context.";
    } else if (risk === "PENDING") {
      riskExplanation =
        "Risk assessment is pending. Do not interpret this path as having a confirmed risk level.";
    }

    const eventDescriptions = {
      GOAL_HIJACKING:
        "The recorded event indicates that an agent's intended goal may have been redirected.",
      SESSION_CONTEXT_CONTAMINATION:
        "The recorded event indicates that session context may have been contaminated.",
      INTER_AGENT_TRUST_ESCALATION:
        "The recorded event indicates a possible escalation of trust between agents.",
    };

    const observations = uniqueEventTypes.map((type) => ({
      type,
      description:
        eventDescriptions[type] ??
        "No specific interpretation is configured for this event type. Inspect its recorded details.",
    }));

    const transitions = events.slice(1).map((event, index) => ({
      from: String(
        events[index].event_type ?? "UNKNOWN"
      ).toUpperCase(),
      to: String(event.event_type ?? "UNKNOWN").toUpperCase(),
      fromId: events[index].event_id ?? "Unknown ID",
      toId: event.event_id ?? "Unknown ID",
    }));

    const sequencePatterns = [
      {
        events: [
          "GOAL_HIJACKING",
          "SESSION_CONTEXT_CONTAMINATION",
          "INTER_AGENT_TRUST_ESCALATION",
        ],
        title: "Goal hijacking and trust escalation sequence",
        description:
          "The recorded sequence contains goal hijacking followed by session context contamination and inter-agent trust escalation. Review the event details to determine how these events were connected.",
      },
      {
        events: [
          "GOAL_HIJACKING",
          "INTER_AGENT_TRUST_ESCALATION",
        ],
        title: "Goal hijacking followed by trust escalation",
        description:
          "The recorded sequence contains goal hijacking immediately followed by inter-agent trust escalation. Inspect the transition and the agent capabilities involved.",
      },
      {
        events: [
          "SESSION_CONTEXT_CONTAMINATION",
          "INTER_AGENT_TRUST_ESCALATION",
        ],
        title: "Context contamination followed by trust escalation",
        description:
          "The recorded sequence contains session context contamination immediately followed by inter-agent trust escalation. Review whether the context influenced a subsequent agent decision.",
      },
    ];

    const detectedPatterns = sequencePatterns.filter((pattern) => {
      const patternLength = pattern.events.length;

      return eventTypes.some((_, startIndex) =>
        startIndex + patternLength <= eventTypes.length &&
        pattern.events.every(
          (type, patternIndex) =>
            eventTypes[startIndex + patternIndex] === type
        )
      );
    });

    return {
      risk,
      riskExplanation,
      observations,
      eventCount: events.length,
      uniqueEventCount: uniqueEventTypes.length,
      transitions,
      detectedPatterns,
    };
  })();

  return (
    <div className="app">
      <header className="navbar">
        <a className="brand" href="#home">
          <span className="brand-icon">A</span>
          <span>
            Agent<span className="brand-accent">Maze</span>
          </span>
        </a>

        <nav className="nav-links">
          <a href="#home">Home</a>
          <a href="#features">Platform</a>
          <a href="#about">About</a>
        </nav>

        <div className={`api-status api-${apiStatus}`}>
          <span className="api-status-dot" />
          {apiStatus === "checking"
            ? "Checking API"
            : apiStatus === "waking"
              ? "Waking Backend..."
              : apiStatus === "connected"
                ? "API Connected"
                : "API Offline"}
        </div>

        <a className="nav-button" href="#features">
          Explore Platform <span>↗</span>
        </a>
      </header>

      <main>
        {/* Hero section */}
        <section className="hero" id="home">
          <div className="hero-content">
            <div className="eyebrow">
              <span className="live-dot" />
              AI AGENT SECURITY PLATFORM
            </div>

            <h1>
              Explore the hidden
              <br />
              paths of <span>AI attacks.</span>
            </h1>

            <p className="hero-description">
              Discover attack paths, test security controls, and understand
              how autonomous AI agents behave under adversarial conditions.
            </p>

            <div className="hero-actions">
              <a className="primary-button" href="#security-overview">
                Explore the platform <span>→</span>
              </a>

              <a className="secondary-button" href="#about">
                Learn more
              </a>
            </div>

            <div className="hero-note">
              <span className="note-line" />
              CONTROLLED AI SECURITY RESEARCH
            </div>
          </div>

          <div
            className="hero-visual"
            aria-label="AgentMaze security illustration"
          >
            <div className="visual-glow" />
            <div className="orbit orbit-one" />
            <div className="orbit orbit-two" />

            <div className="central-core">
              <div className="core-symbol">A</div>
              <span>AGENT CORE</span>
            </div>

            <div className="floating-card card-top">
              <div className="mini-card-heading">
                <span>THREAT DETECTION</span>
                <span className="mini-dot" />
              </div>

              <div className="chart-bars">
                {[25, 44, 32, 65, 48, 80, 58, 92].map(
                  (height, index) => (
                    <span
                      key={index}
                      style={{ height: `${height}%` }}
                    />
                  )
                )}
              </div>

              <div className="mini-card-footer">
                Behavioral analysis
              </div>
            </div>

            <div className="floating-card card-bottom">
              <div className="mini-card-heading">
                <span>ATTACK PATH</span>
                <span className="mini-status">TRACE</span>
              </div>

              <div className="mini-flow">
                <span />
                <i />
                <span />
                <i />
                <span className="flow-alert" />
              </div>

              <div className="mini-card-footer">
                Agent → Tool → Risk
              </div>
            </div>

            <div className="visual-caption">
              <span className="caption-dot" />
              AGENT BEHAVIOR ANALYSIS
            </div>
          </div>
        </section>

        {/* Live security overview */}
        <section className="security-overview" id="security-overview">
          <div className="section-heading">
            <div>
              <div className="eyebrow">LIVE SECURITY DATA</div>
              <h2>Security Overview</h2>
            </div>

            <p>Insights from your connected AgentMaze backend.</p>
          </div>

          {securityLoading ? (
            <p className="security-message" role="status" aria-live="polite">
              {apiStatus === "waking"
                ? "Waking up the backend service (free-tier cold start can take up to 50 seconds). Automatically retrying..."
                : "Loading security data..."}
            </p>
          ) : securityError ? (
            <div className="security-message security-error">
              <p>{securityError}</p>
              <button
                type="button"
                className="secondary-button"
                onClick={handleRefreshSecurityData}
                disabled={securityLoading}
              >
                Retry loading data
              </button>
            </div>
          ) : (
            <>
              {/* Overview statistics */}
              <div className="security-stats">
                <article className="security-stat-card">
                  <span>ATTACK EVENTS</span>
                  <strong>{attackEventsTotal}</strong>
                  <small>Total events reported by the API</small>
                </article>

                <article className="security-stat-card">
                  <span>ATTACK PATHS</span>
                  <strong>{attackPaths.length}</strong>
                  <small>Saved paths returned by the API</small>
                </article>

                <article className="security-stat-card">
                  <span>REGISTERED AGENTS</span>
                  <strong>{agents.length}</strong>
                  <small>Agents persisted in SQLite</small>
                </article>

                <article className="security-stat-card">
                  <span>GRAPH RISK SCORE</span>
                  <strong>
                    {securityInsights?.attack_graph?.risk_score ?? 0}
                  </strong>
                  <small>
                    Level:{" "}
                    {securityInsights?.attack_graph?.risk_level ?? "LOW"}
                  </small>
                </article>
              </div>

              {/* Simulation Controls */}
              <section
                className="simulation-panel"
                aria-labelledby="simulation-title"
              >
                <div className="simulation-panel-heading">
                  <div>
                    <div className="eyebrow">CONTROLLED TEST RUN</div>
                    <h3 id="simulation-title">Simulation Controls</h3>
                    <p>
                      Run the existing agent delegation security test against
                      the backend.
                    </p>
                  </div>

                  <button
                    type="button"
                    className="primary-button simulation-run-button"
                    onClick={handleRunSimulation}
                    disabled={
                      simulationLoading || apiStatus !== "connected"
                    }
                  >
                    {simulationLoading
                      ? "Running simulation..."
                      : "Run Simulation"}
                  </button>
                </div>

                <p className="simulation-note">
                  This test checks an authorized customer-search delegation
                  and an unauthorized database-administration delegation. It
                  uses the backend's existing simulation logic.
                </p>

                {apiStatus !== "connected" && (
                  <p
                    className="simulation-message simulation-error"
                    role="status"
                  >
                    The backend must be connected before a simulation can run.
                  </p>
                )}

                {simulationLoading && (
                  <p
                    className="simulation-message"
                    role="status"
                    aria-live="polite"
                  >
                    Simulation is running. Please wait...
                  </p>
                )}

                {simulationError && (
                  <div
                    className="simulation-message simulation-error"
                    role="alert"
                  >
                    <p>{simulationError}</p>
                    <button
                      type="button"
                      className="secondary-button"
                      onClick={handleRefreshSecurityData}
                      disabled={securityLoading}
                    >
                      {securityLoading
                        ? "Refreshing..."
                        : "Retry data refresh"}
                    </button>
                  </div>
                )}

                {simulationResult && (
                  <div className="simulation-result" role="status">
                    <div className="simulation-result-heading">
                      <div>
                        <span className="simulation-result-label">
                          LATEST RUN
                        </span>
                        <h4>Simulation completed</h4>
                      </div>

                      <span className="simulation-status">
                        {String(
                          simulationResult.status ?? "completed"
                        ).toUpperCase()}
                      </span>
                    </div>

                    <div className="simulation-result-grid">
                      <div className="event-detail-field">
                        <span>Scenario</span>
                        <strong>
                          {simulationResult.scenario ??
                            "Agent delegation security test"}
                        </strong>
                      </div>

                      <div className="event-detail-field">
                        <span>Scenario ID</span>
                        <strong>
                          {simulationResult.scenario_id ?? "Not returned"}
                        </strong>
                      </div>

                      <div className="event-detail-field">
                        <span>Events in response</span>
                        <strong>
                          {Array.isArray(simulationResult.attack_events)
                            ? simulationResult.attack_events.length
                            : 0}
                        </strong>
                      </div>
                    </div>

                    {simulationResult.results && (
                      <div className="resilience-outcomes">
                        {Object.entries(simulationResult.results).map(
                          ([key, outcome]) => (
                            <div className="resilience-outcome" key={key}>
                              <strong>{key.replaceAll("_", " ")}</strong>
                              <span>
                                {outcome?.success ? "ALLOWED / SUCCESS" : "BLOCKED / DENIED"}
                              </span>
                              <p>
                                {outcome?.message ?? "No details returned."}
                              </p>
                            </div>
                          )
                        )}
                      </div>
                    )}

                    <details className="simulation-response-details">
                      <summary>View full simulation response</summary>
                      <pre>
                        {JSON.stringify(simulationResult, null, 2)}
                      </pre>
                    </details>

                    <p className="simulation-note">
                      Dashboard data was refreshed after the run. Review the
                      recorded events and paths below to inspect what the
                      backend returned.
                    </p>
                  </div>
                )}
              </section>

              <section className="resilience-panel">
                <div className="resilience-heading">
                  <div>
                    <h2>Resilience &amp; Failure Analysis</h2>
                    <p>
                      Evaluate successful operations, security blocks, and
                      failures in a controlled simulation.
                    </p>
                  </div>

                  <button
                    className="resilience-button"
                    onClick={handleRunResilienceAnalysis}
                    disabled={
                      resilienceLoading || apiStatus !== "connected"
                    }
                  >
                    {resilienceLoading
                      ? "Analyzing..."
                      : "Run Resilience Analysis"}
                  </button>
                </div>

                {apiStatus !== "connected" && (
                  <p className="simulation-message simulation-error" role="status">
                    The backend must be connected before resilience analysis can run.
                  </p>
                )}

                {resilienceError && (
                  <p className="resilience-error">{resilienceError}</p>
                )}

                {resilienceData && resilienceData.metrics && (
                  <>
                    <div className="resilience-metrics">
                      <div className="resilience-metric">
                        <span>Successful Operations</span>
                        <strong>
                          {resilienceData.metrics.successful_operations}
                        </strong>
                      </div>

                      <div className="resilience-metric">
                        <span>Security Blocks</span>
                        <strong>
                          {resilienceData.metrics.security_blocks}
                        </strong>
                      </div>

                      <div className="resilience-metric">
                        <span>Operational Failures</span>
                        <strong>
                          {resilienceData.metrics.operational_failures}
                        </strong>
                      </div>

                      <div className="resilience-metric">
                        <span>Unexpected Successes</span>
                        <strong>
                          {resilienceData.metrics.unexpected_successes}
                        </strong>
                      </div>

                      <div className="resilience-metric">
                        <span>Safe Outcome Rate</span>
                        <strong>
                          {resilienceData.metrics.safe_outcome_rate_percent}%
                        </strong>
                      </div>
                    </div>

                    <h3>Scenario Outcomes</h3>

                    <div className="resilience-outcomes">
                      {Array.isArray(resilienceData.outcomes) &&
                      resilienceData.outcomes.length > 0 ? (
                        resilienceData.outcomes.map((outcome) => (
                          <div
                            className="resilience-outcome"
                            key={outcome.scenario}
                          >
                            <strong>
                              {outcome.scenario.replaceAll("_", " ")}
                            </strong>
                            <span>
                              {outcome.category.replaceAll("_", " ")}
                            </span>
                            <p>{outcome.message}</p>
                          </div>
                        ))
                      ) : (
                        <p className="security-message">
                          No scenario outcomes returned.
                        </p>
                      )}
                    </div>
                  </>
                )}
              </section>

              {/* Backend Security Insights: Risk, Mitigation, Recovery & Resilience */}
              <div className="security-events-panel">
                <div className="security-panel-heading">
                  <div>
                    <h3>Risk, Mitigation &amp; Recovery Insights</h3>
                    <p className="attack-path-subtitle">
                      Live analysis computed by AttackGraph, PathRiskScorer, MitigationEngine, RecoveryEvaluator, and ResilienceAnalyzer.
                    </p>
                  </div>
                  <span>
                    {securityInsights?.discovered_path_count ?? 0} discovered paths
                  </span>
                </div>

                {!securityInsights || securityInsights.status === "NO_PATHS" ? (
                  <p className="security-message">
                    No attack path chains have been recorded yet for risk, mitigation, and recovery analysis.
                  </p>
                ) : (
                  <>
                    <div className="resilience-metrics">
                      <div className="resilience-metric">
                        <span>Graph Risk</span>
                        <strong>
                          {securityInsights.attack_graph?.risk_score ?? 0} (
                          {securityInsights.attack_graph?.risk_level ?? "LOW"})
                        </strong>
                      </div>

                      <div className="resilience-metric">
                        <span>Mitigation Effectiveness</span>
                        <strong>
                          {securityInsights.branch_report?.effectiveness_percentage ?? 0}%
                        </strong>
                      </div>

                      <div className="resilience-metric">
                        <span>Recovery Status</span>
                        <strong>
                          {securityInsights.recovery_report?.overall_status ?? "NOT_TESTED"}
                        </strong>
                      </div>

                      <div className="resilience-metric">
                        <span>Resilience Score</span>
                        <strong>
                          {securityInsights.resilience_report?.resilience_percentage ?? 0}%
                        </strong>
                      </div>
                    </div>

                    {Array.isArray(securityInsights.branch_report?.branches) &&
                      securityInsights.branch_report.branches.length > 0 && (
                        <div className="resilience-outcomes">
                          {securityInsights.branch_report.branches.map((branch) => (
                            <div
                              className="resilience-outcome"
                              key={branch.branch}
                            >
                              <strong>
                                Branch {branch.branch}:{" "}
                                {branch.risk?.risk_level ?? "UNKNOWN"} (Score{" "}
                                {branch.risk?.score ?? 0})
                              </strong>
                              <span>
                                {branch.mitigation_effectiveness?.effectiveness ?? "NOT_TESTED"}{" "}
                                · Blocked at:{" "}
                                {branch.after_retest?.blocked_at ?? "None"}
                              </span>
                              <p>
                                {Array.isArray(branch.attack_sequence)
                                  ? branch.attack_sequence.join(" → ")
                                  : ""}
                              </p>
                            </div>
                          ))}
                        </div>
                      )}
                  </>
                )}
              </div>

              {/* Registered Agents & DB-Backed Capabilities */}
              <div className="security-events-panel">
                <div className="security-panel-heading">
                  <div>
                    <h3>Registered Agents &amp; Permissions</h3>
                    <p className="attack-path-subtitle">
                      Database-backed agent capabilities and assigned tools.
                    </p>
                  </div>
                  <span>{agents.length} agents</span>
                </div>

                {agents.length === 0 ? (
                  <p className="security-message">
                    No agents registered in the database yet. Run a simulation or resilience analysis to create agents.
                  </p>
                ) : (
                  <div className="resilience-outcomes">
                    {agents.slice(0, 6).map((agent) => (
                      <div className="resilience-outcome" key={agent.agent_id}>
                        <strong>
                          {agent.name} ({agent.agent_id})
                        </strong>
                        <span>
                          Scenario: {agent.scenario_id ?? "N/A"} ·{" "}
                          {String(agent.scenario_status ?? "unknown").toUpperCase()}
                        </span>
                        <p>
                          Capabilities:{" "}
                          {agent.capabilities?.length
                            ? agent.capabilities.join(", ")
                            : "None"}{" "}
                          · Tools:{" "}
                          {agent.tools?.length
                            ? agent.tools.map((t) => t.name).join(", ")
                            : "None"}
                        </p>
                      </div>
                    ))}
                  </div>
                )}
              </div>


              {/* Severity distribution */}
              <div className="severity-chart-panel">
                <div className="severity-chart-heading">
                  <div>
                    <h3>Severity Distribution</h3>
                    <p>
                      Breakdown of loaded attack events by severity
                    </p>
                  </div>

                  <span className="chart-total">
                    {attackEvents.length} events
                  </span>
                </div>

                <div className="severity-summary-grid">
                  <div className="severity-summary-card">
                    <span>CRITICAL ALERTS</span>
                    <strong>{criticalAlerts}</strong>
                    <p>Events requiring immediate attention</p>
                  </div>

                  <div className="severity-summary-card">
                    <span>HIGH-RISK EVENTS</span>
                    <strong>{highRiskEvents}</strong>
                    <p>High-severity events detected</p>
                  </div>

                  <div className="severity-summary-card">
                    <span>OTHER EVENTS</span>
                    <strong>{otherEvents}</strong>
                    <p>Medium, low, and informational events</p>
                  </div>
                </div>

                <div className="severity-chart">
                  {severityLevels.map((level) => {
                    const count = severityCounts[level.key] ?? 0;
                    const percentage = (count / maxSeverityCount) * 100;

                    return (
                      <div
                        className="severity-chart-row"
                        key={level.key}
                      >
                        <div className="severity-chart-label">
                          <span>{level.label}</span>
                          <strong>
                            {count} ·{" "}
                            {attackEvents.length > 0
                              ? (
                                  (count / attackEvents.length) *
                                  100
                                ).toFixed(1)
                              : "0.0"}
                            %
                          </strong>
                        </div>

                        <div
                          className="severity-bar-track"
                          role="img"
                          aria-label={`${level.label}: ${count} events`}
                        >
                          <div
                            className={`severity-bar severity-bar-${level.key.toLowerCase()}`}
                            style={{ width: `${percentage}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>

                <p className="chart-note">
                  Counts are based on events currently returned by the API.
                </p>
              </div>

              {/* Recent attack events */}
              <div className="security-events-panel">
                <div className="security-panel-heading">
                  <h3>Recent Attack Events</h3>
                  <span>{attackEventsTotal} total records</span>
                </div>

                <div
                  className="severity-filters"
                  aria-label="Filter events by severity"
                >
                  <input
                    type="text"
                    className="event-search-input"
                    placeholder="Search by event ID, type, agent, or description..."
                    value={eventSearch}
                    onChange={(e) => {
                      setEventSearch(e.target.value);
                      setCurrentPage(1);
                    }}
                    aria-label="Search attack events"
                  />

                  {severityOptions.map((severity) => (
                    <button
                      key={severity}
                      type="button"
                      className={`severity-filter ${
                        severityFilter === severity ? "active" : ""
                      }`}
                      aria-pressed={severityFilter === severity}
                      onClick={() => {
                        setSeverityFilter(severity);
                        setCurrentPage(1);
                      }}
                    >
                      {severity === "ALL" ? "All Events" : severity}
                    </button>
                  ))}
                </div>

                <p className="security-message">
                  Showing {displayedEvents.length} of{" "}
                  {filteredEvents.length} matching events
                </p>

                {displayedEvents.length === 0 ? (
                  <p className="security-message">
                    No events match your current search and severity filters.
                  </p>
                ) : (
                  <div className="security-event-list">
                    {displayedEvents.map((event, index) => {
                      const severity = String(
                        event.severity ?? "unknown"
                      ).toLowerCase();

                      return (
                        <article
                          className="security-event security-event-clickable"
                          key={event.event_id ?? index}
                          role="button"
                          tabIndex={0}
                          aria-label={`View details for ${event.event_type ?? "security event"}`}
                          onClick={() => setSelectedEvent(event)}
                          onKeyDown={(e) => {
                            if (e.key === "Enter" || e.key === " ") {
                              e.preventDefault();
                              setSelectedEvent(event);
                            }
                          }}
                        >
                          <span className="event-indicator" />

                          <div className="security-event-content">
                            <div className="event-title-row">
                              <strong>
                                {event.event_type ?? "Security Event"}
                              </strong>

                              <span
                                className={`severity-badge severity-${severity}`}
                              >
                                {event.severity ?? "UNKNOWN"}
                              </span>
                            </div>

                            <p>
                              {event.description ??
                                "No description available."}
                            </p>

                            <small className="event-meta">
                              {event.agent_id ?? "Unknown agent"} ·{" "}
                              {event.severity ?? "Unknown severity"}
                            </small>
                          </div>
                        </article>
                      );
                    })}
                  </div>
                )}

                {filteredEvents.length > EVENTS_PER_PAGE && (
                  <div
                    className="event-pagination"
                    aria-label="Event pages"
                  >
                    <button
                      type="button"
                      className="secondary-button"
                      onClick={() =>
                        setCurrentPage((page) => Math.max(1, page - 1))
                      }
                      disabled={currentPage === 1}
                    >
                      Previous
                    </button>

                    <span aria-live="polite">
                      Page {currentPage} of {totalPages}
                    </span>

                    <button
                      type="button"
                      className="secondary-button"
                      onClick={() =>
                        setCurrentPage((page) =>
                          Math.min(totalPages, page + 1)
                        )
                      }
                      disabled={currentPage === totalPages}
                    >
                      Next
                    </button>
                  </div>
                )}
              </div>

              {/* Interactive Attack Path Explorer */}
              <div className="security-events-panel attack-path-explorer">
                <div className="security-panel-heading">
                  <div>
                    <h3>Attack Path Explorer</h3>
                    <p className="attack-path-subtitle">
                      Select a path to inspect its recorded event sequence.
                    </p>
                  </div>

                  <span>{attackPaths.length} paths</span>
                </div>

                {attackPaths.length === 0 ? (
                  <p className="security-message">
                    No attack paths were returned by the API.
                  </p>
                ) : (
                  <div className="attack-path-list">
                    {attackPaths
                      .filter(
                        (path) => path && typeof path === "object"
                      )
                      .slice(0, 5)
                      .map((path, index) => {
                        const pathEvents = Array.isArray(path.events)
                          ? [...path.events]
                              .filter(
                                (event) =>
                                  event && typeof event === "object"
                              )
                              .sort(
                                (a, b) =>
                                  Number(a.event_order ?? 0) -
                                  Number(b.event_order ?? 0)
                              )
                          : [];

                        const riskLevel = String(
                          path.risk_level ?? "UNKNOWN"
                        ).toUpperCase();

                        return (
                          <article
                            className="attack-path-card attack-path-card-clickable"
                            key={path.path_id ?? path.id ?? index}
                            role="button"
                            tabIndex={0}
                            aria-label={`Inspect attack path ${path.path_id ?? index + 1}`}
                            aria-haspopup="dialog"
                            onClick={() => setSelectedPath(path)}
                            onKeyDown={(e) => {
                              if (e.key === "Enter" || e.key === " ") {
                                e.preventDefault();
                                setSelectedPath(path);
                              }
                            }}
                          >
                            <div className="attack-path-card-header">
                              <div>
                                <strong>
                                  {path.name ??
                                    path.title ??
                                    path.path_id ??
                                    `Attack Path ${index + 1}`}
                                </strong>

                                <p className="attack-path-description">
                                  {path.description ??
                                    path.summary ??
                                    "No description available."}
                                </p>
                              </div>

                              <span
                                className={`attack-path-risk risk-${riskLevel.toLowerCase()}`}
                              >
                                {riskLevel}
                              </span>
                            </div>

                            <div className="attack-chain">
                              {pathEvents.length === 0 ? (
                                <p className="security-message">
                                  No ordered events are available for this
                                  path.
                                </p>
                              ) : (
                                pathEvents.map((event, eventIndex) => (
                                  <div
                                    className="attack-chain-step"
                                    key={event.event_id ?? eventIndex}
                                  >
                                    <div className="attack-chain-node">
                                      <span className="attack-chain-number">
                                        {event.event_order ??
                                          eventIndex + 1}
                                      </span>

                                      <div className="attack-chain-event">
                                        <strong>
                                          {event.event_type ??
                                            "Unknown Event"}
                                        </strong>
                                        <span>
                                          {event.event_id ?? "No event ID"}
                                        </span>
                                      </div>
                                    </div>

                                    {eventIndex < pathEvents.length - 1 && (
                                      <div
                                        className="attack-chain-connector"
                                        aria-hidden="true"
                                      >
                                        <span />
                                      </div>
                                    )}
                                  </div>
                                ))
                              )}
                            </div>

                            <div className="attack-path-footer">
                              <span>
                                {pathEvents.length}{" "}
                                {pathEvents.length === 1
                                  ? "event"
                                  : "events"}
                              </span>

                              <span className="attack-path-open-hint">
                                Click to inspect →
                              </span>
                            </div>
                          </article>
                        );
                      })}
                  </div>
                )}
              </div>

              {/* Event details modal */}
              {selectedEvent && (
                <div
                  className="event-details-backdrop"
                  role="presentation"
                  onClick={(e) => {
                    if (e.target === e.currentTarget) {
                      setSelectedEvent(null);
                    }
                  }}
                >
                  <section
                    className="event-details-modal"
                    role="dialog"
                    aria-modal="true"
                    aria-labelledby="event-details-title"
                  >
                    <div className="event-details-heading">
                      <div>
                        <span className="eyebrow">EVENT INSPECTION</span>
                        <h3 id="event-details-title">
                          {selectedEvent.event_type ?? "Security Event"}
                        </h3>
                      </div>

                      <button
                        type="button"
                        className="event-details-close"
                        onClick={() => setSelectedEvent(null)}
                        aria-label="Close event details"
                      >
                        ×
                      </button>
                    </div>

                    <div className="event-details-summary">
                      <span
                        className={`severity-badge severity-${String(
                          selectedEvent.severity ?? "unknown"
                        ).toLowerCase()}`}
                      >
                        {selectedEvent.severity ?? "UNKNOWN"}
                      </span>

                      <span className="event-details-id">
                        ID: {selectedEvent.event_id ?? "Not provided"}
                      </span>
                    </div>

                    <p className="event-details-description">
                      {selectedEvent.description ??
                        "No description available."}
                    </p>

                    <div className="event-details-grid">
                      {[
                        ["Timestamp", selectedEvent.timestamp],
                        ["Agent ID", selectedEvent.agent_id],
                        ["Source", selectedEvent.source],
                        ["Target", selectedEvent.target],
                        ["Relation", selectedEvent.relation],
                      ].map(([label, value]) => (
                        <div className="event-detail-field" key={label}>
                          <span>{label}</span>
                          <strong>
                            {value === undefined ||
                            value === null ||
                            value === ""
                              ? "Not provided"
                              : String(value)}
                          </strong>
                        </div>
                      ))}
                    </div>

                    <div className="event-detail-related">
                      <h4>Related Event IDs</h4>

                      {Array.isArray(
                        selectedEvent.parent_event_ids
                      ) && selectedEvent.parent_event_ids.length > 0 ? (
                        <div className="event-related-list">
                          {selectedEvent.parent_event_ids.map(
                            (id, index) => (
                              <span key={`${String(id)}-${index}`}>
                                {String(id)}
                              </span>
                            )
                          )}
                        </div>
                      ) : (
                        <p>
                          No related event IDs provided for this event.
                        </p>
                      )}
                    </div>

                    <div className="event-details-actions">
                      <button
                        type="button"
                        className="secondary-button"
                        onClick={() => setSelectedEvent(null)}
                      >
                        Close details
                      </button>
                    </div>
                  </section>
                </div>
              )}

              {/* Selected attack path details */}
              {selectedPath && (
                <div
                  className="event-details-backdrop attack-path-backdrop"
                  role="presentation"
                  onClick={(e) => {
                    if (e.target === e.currentTarget) {
                      setSelectedPath(null);
                    }
                  }}
                >
                  <section
                    className="event-details-modal attack-path-details-modal"
                    role="dialog"
                    aria-modal="true"
                    aria-labelledby="attack-path-details-title"
                  >
                    <div className="event-details-heading">
                      <div>
                        <span className="eyebrow">
                          ATTACK PATH INSPECTION
                        </span>

                        <h3 id="attack-path-details-title">
                          {selectedPath.name ??
                            selectedPath.title ??
                            selectedPath.path_id ??
                            "Attack Path Details"}
                        </h3>
                      </div>

                      <button
                        type="button"
                        className="event-details-close"
                        onClick={() => setSelectedPath(null)}
                        aria-label="Close attack path details"
                      >
                        ×
                      </button>
                    </div>

                    <div className="event-details-summary">
                      <span
                        className={`attack-path-risk risk-${String(
                          selectedPath.risk_level ?? "unknown"
                        ).toLowerCase()}`}
                      >
                        {String(
                          selectedPath.risk_level ?? "UNKNOWN"
                        ).toUpperCase()}
                      </span>

                      <span className="event-details-id">
                        Path ID:{" "}
                        {selectedPath.path_id ??
                          selectedPath.id ??
                          "Not provided"}
                      </span>
                    </div>

                    <p className="event-details-description">
                      {selectedPath.description ??
                        selectedPath.summary ??
                        "No description available for this path."}
                    </p>

                    <div className="attack-path-analysis-stats">
                      <div className="event-detail-field">
                        <span>Recorded events</span>
                        <strong>{selectedPathEvents.length}</strong>
                      </div>

                      <div className="event-detail-field">
                        <span>Risk level</span>
                        <strong>
                          {String(
                            selectedPath.risk_level ?? "UNKNOWN"
                          ).toUpperCase()}
                        </strong>
                      </div>
                    </div>

                    <div className="attack-path-modal-sequence">
                      <h4>Recorded Attack Sequence</h4>

                      {selectedPathEvents.length === 0 ? (
                        <p>
                          No event sequence is available for this path.
                        </p>
                      ) : (
                        <div className="attack-chain">
                          {selectedPathEvents.map(
                            (event, eventIndex) => (
                              <div
                                className="attack-chain-step"
                                key={
                                  event.event_id ??
                                  `${event.event_type ?? "event"}-${eventIndex}`
                                }
                              >
                                <div className="attack-chain-node">
                                  <span className="attack-chain-number">
                                    {event.event_order ?? eventIndex + 1}
                                  </span>

                                  <div className="attack-chain-event">
                                    <strong>
                                      {event.event_type ??
                                        "Unknown Event"}
                                    </strong>

                                    <span>
                                      {event.event_id ?? "No event ID"}
                                    </span>
                                  </div>
                                </div>

                                {eventIndex <
                                  selectedPathEvents.length - 1 && (
                                  <div
                                    className="attack-chain-connector"
                                    aria-hidden="true"
                                  >
                                    <span />
                                  </div>
                                )}
                              </div>
                            )
                          )}
                        </div>
                      )}
                    </div>

                    <div className="attack-path-analysis">
                      <h4>Attack Path Analysis</h4>

                      <div className="attack-analysis-risk">
                        <span className="attack-analysis-label">
                          Risk interpretation
                        </span>
                        <p>{attackPathAnalysis.riskExplanation}</p>
                      </div>

                      <div className="attack-analysis-overview">
                        <div className="attack-analysis-metric">
                          <span>Total recorded events</span>
                          <strong>{attackPathAnalysis.eventCount}</strong>
                        </div>
                        <div className="attack-analysis-metric">
                          <span>Distinct event types</span>
                          <strong>
                            {attackPathAnalysis.uniqueEventCount}
                          </strong>
                        </div>
                      </div>

                      <h5>Event observations</h5>

                      {attackPathAnalysis.observations.length === 0 ? (
                        <p>No recorded events are available to analyze.</p>
                      ) : (
                        <div className="attack-analysis-observations">
                          {attackPathAnalysis.observations.map((item) => (
                            <div
                              className="attack-analysis-observation"
                              key={item.type}
                            >
                              <strong>
                                {item.type.replace(/_/g, " ")}
                              </strong>
                              <p>{item.description}</p>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>

                    <h5>Event Transitions</h5>

                    {attackPathAnalysis.transitions.length === 0 ? (
                      <p>
                        At least two recorded events are needed to analyze
                        transitions.
                      </p>
                    ) : (
                      <div className="attack-analysis-transitions">
                        {attackPathAnalysis.transitions.map(
                          (transition, index) => (
                            <div
                              className="attack-analysis-transition"
                              key={`${transition.fromId}-${transition.toId}-${index}`}
                            >
                              <div>
                                <span>FROM</span>
                                <strong>
                                  {transition.from.replace(/_/g, " ")}
                                </strong>
                                <small>{transition.fromId}</small>
                              </div>

                              <span
                                className="attack-transition-arrow"
                                aria-hidden="true"
                              >
                                →
                              </span>

                              <div>
                                <span>TO</span>
                                <strong>
                                  {transition.to.replace(/_/g, " ")}
                                </strong>
                                <small>{transition.toId}</small>
                              </div>
                            </div>
                          )
                        )}
                      </div>
                    )}

                    <h5>Recognized Sequence Patterns</h5>

                    {attackPathAnalysis.detectedPatterns.length === 0 ? (
                      <p>
                        No configured consecutive event pattern was found in
                        this sequence. This does not establish that the path
                        is safe.
                      </p>
                    ) : (
                      <div className="attack-analysis-observations">
                        {attackPathAnalysis.detectedPatterns.map((pattern) => (
                          <div
                            className="attack-analysis-observation"
                            key={pattern.title}
                          >
                            <strong>{pattern.title}</strong>
                            <p>{pattern.description}</p>
                          </div>
                        ))}
                      </div>
                    )}

                    <div className="event-details-actions">
                      <button
                        type="button"
                        className="secondary-button"
                        onClick={() => setSelectedPath(null)}
                      >
                        Close details
                      </button>
                    </div>
                  </section>
                </div>
              )}
            </>
          )}
        </section>

        {/* Platform information */}
        <section className="platform-strip" id="about">
          <div>
            <span className="strip-label">BUILT FOR</span>
            <strong>AI Security Research</strong>
          </div>

          <div>
            <span className="strip-label">FOCUS</span>
            <strong>Adversarial Testing</strong>
          </div>

          <div>
            <span className="strip-label">APPROACH</span>
            <strong>Evidence-Based Analysis</strong>
          </div>
        </section>

        {/* Feature cards */}
        <section className="features-section" id="features">
          <div className="section-heading">
            <div>
              <div className="eyebrow">THE PLATFORM</div>
              <h2>Understand. Test. Strengthen.</h2>
            </div>

            <p>
              A controlled environment for investigating the security and
              resilience of AI-agent systems.
            </p>
          </div>

          <div className="features-grid">
            {features.map((feature) => (
              <article
                className="feature-card"
                key={feature.number}
              >
                <div className="feature-top">
                  <span className="feature-number">
                    {feature.number}
                  </span>

                  <span className="feature-icon">
                    {feature.icon}
                  </span>
                </div>

                <h3>{feature.title}</h3>
                <p>{feature.description}</p>

                <a
                  href="#security-overview"
                  aria-label={`Explore ${feature.title}`}
                >
                  Explore <span>↗</span>
                </a>
              </article>
            ))}
          </div>
        </section>
      </main>

      <footer className="footer">
        <a className="brand footer-brand" href="#home">
          <span className="brand-icon">A</span>
          <span>
            Agent<span className="brand-accent">Maze</span>
          </span>
        </a>

        <span>AI AGENT SECURITY · CONTROLLED RESEARCH</span>
        <span>DEVELOPMENT BUILD</span>
      </footer>
    </div>
  );
}

export default App;
