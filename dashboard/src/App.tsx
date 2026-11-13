import { useEffect, useState } from "react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  get,
  patch,
  type Alert,
  type Endpoint,
  type Event,
  type Rule,
  type Statistics,
} from "./api";

type Page = "Overview" | "Endpoints" | "Alerts" | "Events" | "Rules";
const pages: Page[] = ["Overview", "Endpoints", "Alerts", "Events", "Rules"];

function fmt(value: string | null | undefined) {
  return value ? new Date(value).toLocaleString() : "Never";
}

function App() {
  const [token, setToken] = useState(
    sessionStorage.getItem("analyst_token") || "",
  );
  const [draft, setDraft] = useState("");
  const [page, setPage] = useState<Page>("Overview");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [endpoints, setEndpoints] = useState<Endpoint[]>([]);
  const [events, setEvents] = useState<Event[]>([]);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [stats, setStats] = useState<Statistics | null>(null);
  const [rules, setRules] = useState<Rule[]>([]);
  const [selectedAlert, setSelectedAlert] = useState<Alert | null>(null);
  const [noteDraft, setNoteDraft] = useState("");
  const [filter, setFilter] = useState("");

  useEffect(() => {
    if (!token) return;
    let cancelled = false;
    setLoading(true);
    setError("");
    Promise.all([
      get<Endpoint[]>("agents", token),
      get<Event[]>("events?limit=200", token),
      get<Alert[]>("alerts?limit=200", token),
      get<Statistics>("alerts/statistics", token),
      get<Rule[]>("rules", token),
    ])
      .then(([hosts, activity, findings, summary, loadedRules]) => {
        if (!cancelled) {
          setEndpoints(hosts);
          setEvents(activity);
          setAlerts(findings);
          setStats(summary);
          setRules(loadedRules);
        }
      })
      .catch((err: Error) => {
        if (!cancelled) setError(err.message);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [token]);

  async function investigate(alert: Alert) {
    setError("");
    try {
      const detail = await get<Alert>(`alerts/${alert.id}`, token);
      setSelectedAlert(detail);
      setNoteDraft(detail.notes || "");
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function toggleRule(rule: Rule) {
    setError("");
    try {
      await patch(`rules/${rule.id}`, token, { enabled: !rule.enabled });
      setRules(
        rules.map((r) =>
          r.id === rule.id ? { ...r, enabled: !r.enabled } : r,
        ),
      );
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function updateAlert(body: { status?: string; notes?: string }) {
    if (!selectedAlert) return;
    setError("");
    try {
      const result = await patch<{ status: string; notes: string }>(
        `alerts/${selectedAlert.id}`,
        token,
        body,
      );
      setSelectedAlert({
        ...selectedAlert,
        status: result.status,
        notes: result.notes,
      });
      setAlerts(
        alerts.map((a) =>
          a.id === selectedAlert.id ? { ...a, status: result.status } : a,
        ),
      );
    } catch (err) {
      setError((err as Error).message);
    }
  }

  if (!token)
    return (
      <main className="login">
        <section className="loginCard">
          <div className="brand">
            ◆ SENTINEL<span>EDR</span>
          </div>
          <h1>Analyst access</h1>
          <p>Enter the analyst token configured for this local deployment.</p>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              sessionStorage.setItem("analyst_token", draft);
              setToken(draft);
            }}
          >
            <label htmlFor="token">Access token</label>
            <input
              id="token"
              type="password"
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              required
              autoComplete="off"
            />
            <button type="submit">Open console</button>
          </form>
        </section>
      </main>
    );

  const chartData = Object.entries(
    events.reduce<Record<string, number>>((acc, e) => {
      const hour = e.timestamp.slice(0, 13);
      acc[hour] = (acc[hour] || 0) + 1;
      return acc;
    }, {}),
  )
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([hour, count]) => ({ hour: hour.slice(5).replace("T", " "), count }));
  const filteredAlerts = alerts.filter((a) =>
    `${a.title} ${a.severity} ${a.status} ${a.endpoint_id}`
      .toLowerCase()
      .includes(filter.toLowerCase()),
  );
  const filteredEvents = events.filter((e) =>
    `${e.event_type} ${e.executable || ""} ${e.endpoint_id}`
      .toLowerCase()
      .includes(filter.toLowerCase()),
  );

  return (
    <div className="shell">
      <aside>
        <div className="brand">
          ◆ SENTINEL<span>EDR</span>
        </div>
        <p className="navLabel">WORKSPACE</p>
        <nav aria-label="Main navigation">
          {pages.map((p) => (
            <button
              className={page === p ? "active" : ""}
              key={p}
              onClick={() => {
                setPage(p);
                setFilter("");
                setSelectedAlert(null);
              }}
            >
              {p}
            </button>
          ))}
        </nav>
        <div className="sideBottom">
          <div className="statusDot" /> Local deployment
          <button
            onClick={() => {
              sessionStorage.removeItem("analyst_token");
              setToken("");
            }}
          >
            Sign out
          </button>
        </div>
      </aside>
      <main className="content">
        <header>
          <div>
            <p className="eyebrow">SECURITY OPERATIONS</p>
            <h1>{page}</h1>
          </div>
          <div className="headerStatus">● LIVE API DATA</div>
        </header>
        {loading && <div className="notice">Loading security data…</div>}
        {error && (
          <div role="alert" className="notice error">
            {error}
          </div>
        )}
        {!loading && !error && (
          <>
            {page === "Overview" && (
              <>
                <div className="cards">
                  <article>
                    <span>REGISTERED ENDPOINTS</span>
                    <strong>{stats?.endpoints ?? "—"}</strong>
                  </article>
                  <article>
                    <span>PROCESS EVENTS</span>
                    <strong>{stats?.events ?? "—"}</strong>
                  </article>
                  <article>
                    <span>ACTIVE ALERTS</span>
                    <strong>{stats?.active_alerts ?? "—"}</strong>
                  </article>
                  <article>
                    <span>VISIBLE ENDPOINTS</span>
                    <strong>{endpoints.length}</strong>
                  </article>
                </div>
                <div className="grid">
                  <section className="panel">
                    <div className="panelHead">
                      <h2>Event volume</h2>
                      <small>Latest 200 process events · UTC hour</small>
                    </div>
                    {chartData.length ? (
                      <div className="chart">
                        <ResponsiveContainer width="100%" height="100%">
                          <AreaChart data={chartData}>
                            <defs>
                              <linearGradient
                                id="volume"
                                x1="0"
                                y1="0"
                                x2="0"
                                y2="1"
                              >
                                <stop
                                  offset="5%"
                                  stopColor="#38bdf8"
                                  stopOpacity={0.4}
                                />
                                <stop
                                  offset="95%"
                                  stopColor="#38bdf8"
                                  stopOpacity={0}
                                />
                              </linearGradient>
                            </defs>
                            <CartesianGrid stroke="#283548" vertical={false} />
                            <XAxis dataKey="hour" stroke="#8290a3" />
                            <YAxis stroke="#8290a3" allowDecimals={false} />
                            <Tooltip
                              contentStyle={{
                                background: "#172233",
                                border: "1px solid #34445b",
                                borderRadius: 8,
                              }}
                            />
                            <Area
                              type="monotone"
                              dataKey="count"
                              stroke="#38bdf8"
                              fill="url(#volume)"
                              strokeWidth={2}
                            />
                          </AreaChart>
                        </ResponsiveContainer>
                      </div>
                    ) : (
                      <p className="empty">No process events received yet.</p>
                    )}
                  </section>
                  <section className="panel">
                    <div className="panelHead">
                      <h2>Recent detections</h2>
                      <small>{alerts.length} shown</small>
                    </div>
                    {alerts.length ? (
                      alerts.slice(0, 6).map((a) => (
                        <button
                          className="alertRow"
                          key={a.id}
                          onClick={() => {
                            setPage("Alerts");
                            investigate(a);
                          }}
                        >
                          <span className="severity">{a.severity}</span>
                          <span>
                            {a.title}
                            <small>{fmt(a.timestamp)}</small>
                          </span>
                        </button>
                      ))
                    ) : (
                      <p className="empty">No detections yet.</p>
                    )}
                  </section>
                </div>
              </>
            )}
            {page === "Endpoints" && (
              <section className="panel">
                <div className="panelHead">
                  <h2>Enrolled endpoints</h2>
                  <small>{endpoints.length} shown</small>
                </div>
                {endpoints.length ? (
                  <div className="tableWrap">
                    <table>
                      <thead>
                        <tr>
                          <th>HOSTNAME</th>
                          <th>OPERATING SYSTEM</th>
                          <th>ARCHITECTURE</th>
                          <th>AGENT</th>
                          <th>LAST SEEN</th>
                          <th>STATUS</th>
                        </tr>
                      </thead>
                      <tbody>
                        {endpoints.map((e) => (
                          <tr key={e.id}>
                            <td>
                              <strong>{e.hostname}</strong>
                              <small>{e.id}</small>
                            </td>
                            <td>{e.operating_system}</td>
                            <td>{e.architecture}</td>
                            <td>{e.agent_version}</td>
                            <td>{fmt(e.last_seen)}</td>
                            <td>
                              <span className="pill">{e.status}</span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p className="empty">No endpoints enrolled yet.</p>
                )}
              </section>
            )}
            {page === "Alerts" && (
              <>
                <div className="toolbar">
                  <input
                    aria-label="Filter alerts"
                    placeholder="Filter alerts…"
                    value={filter}
                    onChange={(e) => setFilter(e.target.value)}
                  />
                </div>
                <section className="panel">
                  <div className="panelHead">
                    <h2>Detections</h2>
                    <small>{filteredAlerts.length} shown</small>
                  </div>
                  {filteredAlerts.length ? (
                    <div className="tableWrap">
                      <table>
                        <thead>
                          <tr>
                            <th>SEVERITY</th>
                            <th>DETECTION</th>
                            <th>ENDPOINT</th>
                            <th>TIME</th>
                            <th>STATUS</th>
                          </tr>
                        </thead>
                        <tbody>
                          {filteredAlerts.map((a) => (
                            <tr
                              key={a.id}
                              onClick={() => investigate(a)}
                              className="clickable"
                            >
                              <td>
                                <span className="severity">{a.severity}</span>
                              </td>
                              <td>
                                <strong>{a.title}</strong>
                                <small>{a.rule_id}</small>
                              </td>
                              <td>{a.endpoint_id.slice(0, 8)}</td>
                              <td>{fmt(a.timestamp)}</td>
                              <td>{a.status}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <p className="empty">No matching alerts.</p>
                  )}
                </section>
                {selectedAlert && (
                  <section className="panel detail">
                    <div className="panelHead">
                      <h2>{selectedAlert.title}</h2>
                      <button onClick={() => setSelectedAlert(null)}>
                        Close
                      </button>
                    </div>
                    <p>{selectedAlert.description}</p>
                    <p>
                      Rule: {selectedAlert.rule_id} · Severity:{" "}
                      {selectedAlert.severity} · Endpoint:{" "}
                      {selectedAlert.endpoint_id}
                    </p>
                    <p>
                      MITRE ATT&CK:{" "}
                      {selectedAlert.mitre_techniques.join(", ") || "None"}
                    </p>
                    <div className="investigationControls">
                      <label htmlFor="alert-status">Status</label>
                      <select
                        id="alert-status"
                        value={selectedAlert.status}
                        onChange={(e) =>
                          updateAlert({ status: e.target.value })
                        }
                      >
                        <option value="open">Open</option>
                        <option value="investigating">Investigating</option>
                        <option value="resolved">Resolved</option>
                        <option value="false_positive">False positive</option>
                      </select>
                      <label htmlFor="alert-notes">Analyst notes</label>
                      <textarea
                        id="alert-notes"
                        maxLength={4000}
                        value={noteDraft}
                        onChange={(e) => setNoteDraft(e.target.value)}
                        placeholder="Add investigation notes…"
                      />
                      <button onClick={() => updateAlert({ notes: noteDraft })}>
                        Save notes
                      </button>
                    </div>
                    <h3>Supporting process events</h3>
                    {selectedAlert.process_events?.map((e) => (
                      <div className="evidence" key={e.id}>
                        <code>{e.id}</code>
                        <span>
                          PID {e.pid} ·{" "}
                          {e.executable || "Executable unavailable"} ·{" "}
                          {fmt(e.timestamp)}
                        </span>
                      </div>
                    ))}
                  </section>
                )}
              </>
            )}
            {page === "Events" && (
              <>
                <div className="toolbar">
                  <input
                    aria-label="Filter events"
                    placeholder="Filter process events…"
                    value={filter}
                    onChange={(e) => setFilter(e.target.value)}
                  />
                  <small>Latest 200 events</small>
                </div>
                <section className="panel">
                  <div className="panelHead">
                    <h2>Process activity</h2>
                    <small>{filteredEvents.length} shown</small>
                  </div>
                  {filteredEvents.length ? (
                    <div className="tableWrap">
                      <table>
                        <thead>
                          <tr>
                            <th>TIME</th>
                            <th>EVENT</th>
                            <th>PID / PPID</th>
                            <th>EXECUTABLE</th>
                            <th>ENDPOINT</th>
                          </tr>
                        </thead>
                        <tbody>
                          {filteredEvents.map((e) => (
                            <tr key={e.id}>
                              <td>{fmt(e.timestamp)}</td>
                              <td>
                                <span className="pill">{e.event_type}</span>
                              </td>
                              <td>
                                {e.pid} / {e.ppid ?? "—"}
                              </td>
                              <td>
                                <strong>{e.executable || "Unavailable"}</strong>
                                <small>{e.command_line?.join(" ")}</small>
                              </td>
                              <td>{e.endpoint_id.slice(0, 8)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <p className="empty">No matching process events.</p>
                  )}
                </section>
              </>
            )}
            {page === "Rules" && (
              <section className="panel">
                <div className="panelHead">
                  <h2>Detection rules</h2>
                  <small>{rules.length} configured</small>
                </div>
                {rules.length ? (
                  rules.map((rule) => (
                    <div className="ruleRow" key={rule.id}>
                      <div>
                        <small>
                          {rule.id} · {rule.severity.toUpperCase()}
                        </small>
                        <h3>{rule.name}</h3>
                        <p>{rule.description}</p>
                        <code>
                          {rule.rule_definition.event_types.join(", ")} ·{" "}
                          {rule.rule_definition.executable_prefixes.join(", ")}
                        </code>
                      </div>
                      <button
                        aria-label={`${rule.enabled ? "Disable" : "Enable"} ${rule.name}`}
                        className={rule.enabled ? "toggle on" : "toggle"}
                        onClick={() => toggleRule(rule)}
                      >
                        {rule.enabled ? "Enabled" : "Disabled"}
                      </button>
                    </div>
                  ))
                ) : (
                  <p className="empty">No detection rules configured.</p>
                )}
              </section>
            )}
          </>
        )}
      </main>
    </div>
  );
}

export default App;
