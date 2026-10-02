"use client";
import { useEffect, useState } from "react";

const API = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";

const metrics = [
  { label: "Scans processed", value: "1,284", delta: "+18%" },
  { label: "Verified findings", value: "43", delta: "+9" },
  { label: "Attack paths", value: "16", delta: "+4" },
  { label: "Policy blocks", value: "7", delta: "-2" },
];

const scanHistory = [
  { name: "vulnerable-vault", status: "BLOCK", risk: 92, time: "2m ago" },
  { name: "stark-labs/bridge", status: "WARN", risk: 74, time: "14m ago" },
  { name: "dex-router-v2", status: "PASS", risk: 26, time: "48m ago" },
  { name: "yield-farm-core", status: "BLOCK", risk: 88, time: "1h ago" },
];

const findings = [
  { name: "Reentrancy in withdraw()", severity: "Critical", status: "Verified" },
  { name: "Missing access control on initializer", severity: "High", status: "Verified" },
  { name: "Weak randomness in mint()", severity: "Medium", status: "Investigated" },
  { name: "Unsafe external call pattern", severity: "Medium", status: "Correlated" },
];

const controls = [
  "Deterministic scanners",
  "Foundry exploit verification",
  "AI-assisted investigation",
  "Policy enforcement",
  "Tenant-safe RBAC",
  "SARIF export",
  "CI gating",
  "Attack path correlation",
];

const navItems = ["Overview", "Projects", "Findings", "Policy", "Reports"];

export default function Home() {
  const [status, setStatus] = useState("checking...");

  useEffect(() => {
    fetch(`${API}/healthz`)
      .then(async (response) => {
        if (!response.ok) throw new Error("API unavailable");
        return response.json();
      })
      .then((data) => setStatus(data.status ?? "ok"))
      .catch(() => setStatus("unreachable"));
  }, []);

  return (
    <main className="app-shell">
      <aside className="sidebar">
        <div className="brand-row">
          <div className="brand-mark">D</div>
          <div>
            <div className="brand-name">DeFiSentinel</div>
            <div className="brand-subtitle">security console</div>
          </div>
        </div>

        <nav className="nav">
          {navItems.map((item, index) => (
            <button key={item} className={`nav-item ${index === 0 ? "active" : ""}`}>
              {item}
            </button>
          ))}
        </nav>

        <div className="sidebar-card">
          <div className="small-label">System health</div>
          <div className="health-row">
            <span className={`dot ${status === "ok" ? "online" : status === "unreachable" ? "offline" : "pending"}`} />
            <strong>{status}</strong>
          </div>
        </div>
      </aside>

      <div className="content">
        <header className="topbar">
          <div>
            <div className="eyebrow">Portfolio overview</div>
            <h1>Security dashboard</h1>
          </div>

          <div className="top-actions">
            <button className="ghost-button">Export</button>
            <button className="primary-button">New scan</button>
          </div>
        </header>

        <section className="metrics-grid">
          {metrics.map((metric) => (
            <div className="metric-card" key={metric.label}>
              <div className="metric-label">{metric.label}</div>
              <div className="metric-value">{metric.value}</div>
              <div className="metric-delta">{metric.delta}</div>
            </div>
          ))}
        </section>

        <section className="main-grid">
          <div className="panel upload-panel">
            <div className="panel-header">
              <div>
                <div className="small-label">Project intake</div>
                <h2>Upload target</h2>
              </div>
              <span className="badge success">Ready</span>
            </div>

            <div className="dropzone">
              <div className="dropzone-icon">↥</div>
              <div className="drop-title">Drop project archive here</div>
              <div className="drop-sub">ZIP, repo snapshot, or Solidity bundle</div>
              <button className="primary-button">Choose file</button>
            </div>
          </div>

          <div className="panel summary-panel">
            <div className="panel-header">
              <div>
                <div className="small-label">Current posture</div>
                <h2>vulnerable-vault</h2>
              </div>
              <span className="badge warning">BLOCK</span>
            </div>

            <div className="score-row">
              <div>
                <div className="small-label">Risk score</div>
                <div className="big-score">92</div>
              </div>
              <div>
                <div className="small-label">Evidence</div>
                <div className="evidence">Verified</div>
              </div>
            </div>

            <ul className="bullet-list">
              <li><span className="bullet critical" /> Reentrancy confirmed</li>
              <li><span className="bullet high" /> Access control gap</li>
              <li><span className="bullet medium" /> Critical path correlated</li>
            </ul>
          </div>
        </section>

        <section className="bottom-grid">
          <div className="panel">
            <div className="panel-header">
              <div>
                <div className="small-label">Recent activity</div>
                <h2>Scan history</h2>
              </div>
            </div>

            <div className="history-table">
              <div className="table-row table-head">
                <span>Project</span>
                <span>Status</span>
                <span>Risk</span>
                <span>Time</span>
              </div>

              {scanHistory.map((item) => (
                <div className="table-row" key={item.name}>
                  <span>{item.name}</span>
                  <span className={`pill ${item.status.toLowerCase()}`}>{item.status}</span>
                  <span>{item.risk}</span>
                  <span>{item.time}</span>
                </div>
              ))}
            </div>
          </div>

          <div className="panel">
            <div className="panel-header">
              <div>
                <div className="small-label">Active controls</div>
                <h2>Built-ins</h2>
              </div>
            </div>

            <div className="chip-list">
              {controls.map((control) => (
                <span className="chip" key={control}>{control}</span>
              ))}
            </div>
          </div>
        </section>

        <section className="panel findings-panel">
          <div className="panel-header">
            <div>
              <div className="small-label">Latest artifacts</div>
              <h2>Findings</h2>
            </div>
            <button className="ghost-button">Review all</button>
          </div>

          <div className="findings-table">
            <div className="table-row table-head">
              <span>Issue</span>
              <span>Severity</span>
              <span>Status</span>
            </div>

            {findings.map((finding) => (
              <div className="table-row" key={finding.name}>
                <span>{finding.name}</span>
                <span className={`severity ${finding.severity.toLowerCase()}`}>{finding.severity}</span>
                <span className="status-soft">{finding.status}</span>
              </div>
            ))}
          </div>
        </section>
      </div>

      <style jsx>{`
        :global(body) {
          margin: 0;
          background: linear-gradient(180deg, #060d16 0%, #0b1320 100%);
          color: #ecf6ff;
          font-family: Inter, "Segoe UI", sans-serif;
        }

        * { box-sizing: border-box; }

        button {
          border: none;
          border-radius: 12px;
          font-weight: 700;
          cursor: pointer;
        }

        .app-shell {
          min-height: 100vh;
          display: grid;
          grid-template-columns: 260px 1fr;
          background: rgba(7, 15, 23, 0.92);
        }

        .sidebar {
          background: rgba(4, 9, 16, 0.96);
          border-right: 1px solid rgba(148, 163, 184, 0.15);
          padding: 24px 18px;
        }

        .brand-row {
          display: flex;
          align-items: center;
          gap: 12px;
          margin-bottom: 30px;
        }

        .brand-mark {
          width: 42px;
          height: 42px;
          display: grid;
          place-items: center;
          border-radius: 14px;
          background: linear-gradient(135deg, #22c55e, #38bdf8);
          color: #04130d;
          font-weight: 800;
        }

        .brand-name {
          font-weight: 700;
          font-size: 1.1rem;
        }

        .brand-subtitle {
          font-size: 0.72rem;
          opacity: 0.72;
          text-transform: uppercase;
          letter-spacing: 0.12em;
        }

        .nav {
          display: grid;
          gap: 8px;
        }

        .nav-item {
          text-align: left;
          padding: 12px 14px;
          border-radius: 12px;
          background: transparent;
          color: rgba(232, 244, 255, 0.75);
          border: 1px solid transparent;
        }

        .nav-item.active {
          background: rgba(30, 41, 59, 0.9);
          border-color: rgba(59, 130, 246, 0.35);
          color: #f8fbff;
        }

        .sidebar-card {
          margin-top: 26px;
          background: rgba(15, 23, 42, 0.8);
          border: 1px solid rgba(148, 163, 184, 0.18);
          border-radius: 16px;
          padding: 16px;
        }

        .health-row {
          margin-top: 10px;
          display: flex;
          align-items: center;
          gap: 8px;
        }

        .content {
          padding: 26px 24px 40px;
        }

        .topbar {
          display: flex;
          justify-content: space-between;
          align-items: center;
          margin-bottom: 20px;
        }

        .eyebrow {
          color: #7dd3fc;
          text-transform: uppercase;
          letter-spacing: 0.12em;
          font-size: 0.68rem;
        }

        h1 {
          margin: 8px 0 0;
          font-size: clamp(2rem, 4vw, 3rem);
          letter-spacing: -0.05em;
        }

        .top-actions {
          display: flex;
          gap: 12px;
        }

        .primary-button {
          background: linear-gradient(135deg, #22c55e, #14b8a6);
          color: #03130d;
          padding: 12px 18px;
          box-shadow: 0 12px 24px rgba(34, 197, 94, 0.18);
        }

        .ghost-button {
          background: rgba(15, 23, 42, 0.8);
          color: #ecf6ff;
          border: 1px solid rgba(148, 163, 184, 0.15);
          padding: 12px 16px;
        }

        .metrics-grid {
          display: grid;
          grid-template-columns: repeat(4, minmax(0, 1fr));
          gap: 16px;
          margin-bottom: 22px;
        }

        .metric-card, .panel {
          background: rgba(15, 23, 42, 0.82);
          border: 1px solid rgba(148, 163, 184, 0.14);
          border-radius: 18px;
          box-shadow: 0 12px 30px rgba(2, 6, 23, 0.28);
        }

        .metric-card {
          padding: 18px 18px 16px;
        }

        .metric-label, .small-label {
          color: rgba(148, 163, 184, 0.75);
          text-transform: uppercase;
          letter-spacing: 0.08em;
          font-size: 0.68rem;
        }

        .metric-value {
          font-size: clamp(1.8rem, 2.5vw, 2.3rem);
          font-weight: 800;
          margin-top: 12px;
          margin-bottom: 8px;
        }

        .metric-delta {
          color: #7dd3fc;
          font-weight: 600;
        }

        .main-grid, .bottom-grid {
          display: grid;
          grid-template-columns: 1.1fr 0.9fr;
          gap: 18px;
          margin-bottom: 22px;
        }

        .panel {
          padding: 20px 20px 18px;
        }

        .panel-header {
          display: flex;
          justify-content: space-between;
          gap: 12px;
          align-items: center;
          margin-bottom: 18px;
        }

        .panel-header h2 {
          margin: 6px 0 0;
          font-size: 1.25rem;
        }

        .badge {
          border-radius: 999px;
          padding: 6px 12px;
          font-size: 0.7rem;
          font-weight: 700;
          border: 1px solid transparent;
        }

        .badge.success {
          background: rgba(34, 197, 94, 0.12);
          color: #86efac;
          border-color: rgba(34, 197, 94, 0.25);
        }

        .badge.warning {
          background: rgba(251, 146, 60, 0.12);
          color: #fdba74;
          border-color: rgba(251, 146, 60, 0.25);
        }

        .dropzone {
          border: 1px dashed rgba(148, 163, 184, 0.3);
          background: rgba(8, 15, 23, 0.6);
          border-radius: 18px;
          min-height: 220px;
          display: grid;
          place-items: center;
          text-align: center;
          padding: 22px;
        }

        .dropzone-icon {
          width: 48px;
          height: 48px;
          border-radius: 50%;
          display: grid;
          place-items: center;
          background: rgba(59, 130, 246, 0.12);
          border: 1px solid rgba(96, 165, 250, 0.24);
          font-size: 1.7rem;
          margin-bottom: 12px;
        }

        .drop-title {
          font-weight: 700;
          margin-bottom: 8px;
        }

        .drop-sub {
          color: rgba(148, 163, 184, 0.8);
          margin-bottom: 16px;
        }

        .score-row {
          display: flex;
          justify-content: space-between;
          align-items: flex-end;
          margin-top: 8px;
        }

        .big-score {
          font-size: 3rem;
          font-weight: 800;
          letter-spacing: -0.06em;
        }

        .evidence {
          font-size: 1.4rem;
          font-weight: 700;
          color: #86efac;
        }

        .bullet-list {
          list-style: none;
          padding: 0;
          margin: 24px 0 0;
          display: grid;
          gap: 12px;
        }

        .bullet-list li {
          display: flex;
          align-items: center;
          gap: 10px;
          color: rgba(226, 232, 240, 0.88);
        }

        .bullet {
          width: 10px;
          height: 10px;
          border-radius: 50%;
          display: inline-block;
        }

        .bullet.critical { background: #ef4444; }
        .bullet.high { background: #f97316; }
        .bullet.medium { background: #facc15; }

        .history-table, .findings-table {
          display: grid;
          gap: 10px;
        }

        .table-row {
          display: grid;
          grid-template-columns: 1.5fr 0.7fr 0.5fr 0.6fr;
          align-items: center;
          gap: 12px;
          padding: 12px 10px;
          border-radius: 12px;
          background: rgba(8, 15, 23, 0.7);
          border: 1px solid rgba(148, 163, 184, 0.1);
        }

        .table-head {
          color: rgba(148, 163, 184, 0.7);
          font-size: 0.68rem;
          text-transform: uppercase;
          letter-spacing: 0.08em;
          background: transparent;
          border: none;
          padding: 0 10px 6px;
        }

        .pill {
          display: inline-flex;
          justify-content: center;
          align-items: center;
          padding: 6px 8px;
          border-radius: 999px;
          font-size: 0.72rem;
          font-weight: 700;
        }

        .pill.block { background: rgba(239, 68, 68, 0.12); color: #fca5a5; }
        .pill.warn { background: rgba(251, 146, 60, 0.12); color: #fdba74; }
        .pill.pass { background: rgba(34, 197, 94, 0.12); color: #86efac; }

        .chip-list {
          display: flex;
          flex-wrap: wrap;
          gap: 10px;
        }

        .chip {
          padding: 8px 12px;
          border-radius: 999px;
          background: rgba(37, 99, 235, 0.12);
          border: 1px solid rgba(96, 165, 250, 0.25);
          color: #dbeafe;
          font-size: 0.78rem;
        }

        .findings-panel {
          margin-top: 0;
        }

        .severity {
          display: inline-flex;
          justify-content: center;
          align-items: center;
          border-radius: 999px;
          padding: 6px 10px;
          font-size: 0.75rem;
          font-weight: 700;
          min-width: 90px;
        }

        .severity.critical { background: rgba(239, 68, 68, 0.12); color: #fca5a5; }
        .severity.high { background: rgba(249, 115, 22, 0.12); color: #fdba74; }
        .severity.medium { background: rgba(234, 179, 8, 0.12); color: #fde68a; }

        .status-soft {
          display: inline-flex;
          align-items: center;
          justify-content: center;
          border-radius: 999px;
          background: rgba(34, 197, 94, 0.12);
          color: #86efac;
          padding: 6px 10px;
          font-size: 0.75rem;
        }

        .dot {
          width: 10px;
          height: 10px;
          border-radius: 50%;
          display: inline-block;
        }

        .online { background: #22c55e; box-shadow: 0 0 10px rgba(34, 197, 94, 0.8); }
        .pending { background: #fbbf24; }
        .offline { background: #ef4444; }

        @media (max-width: 980px) {
          .app-shell {
            grid-template-columns: 1fr;
          }
          .sidebar {
            border-right: none;
            border-bottom: 1px solid rgba(148, 163, 184, 0.15);
          }
          .metrics-grid, .main-grid, .bottom-grid {
            grid-template-columns: 1fr;
          }
        }
      `}</style>
    </main>
  );
}

