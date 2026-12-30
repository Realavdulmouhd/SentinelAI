import { HashRouter, NavLink, Route, Routes, useLocation } from "react-router-dom";

import { api, DATA_MODE } from "./api";
import { DatasetCitation } from "./components/citation";
import { useAsync } from "./components/ui";
import { count } from "./format";
import { Alerts } from "./pages/Alerts";
import { Evaluation } from "./pages/Evaluation";
import { Investigation } from "./pages/Investigation";
import { Network } from "./pages/Network";
import { Overview } from "./pages/Overview";
import { System } from "./pages/System";
import { Traffic } from "./pages/Traffic";

const icon = (d: string) => (
  <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
    <path d={d} />
  </svg>
);

const NAV = [
  { to: "/", label: "Overview", end: true, icon: icon("M2 2h5v5H2zM9 2h5v3H9zM9 7h5v7H9zM2 9h5v5H2z") },
  { to: "/traffic", label: "Traffic", icon: icon("M1 8h3l2-5 4 10 2-5h3") },
  { to: "/alerts", label: "Alerts", icon: icon("M8 1.5 14.5 13h-13zM8 6v3.5M8 11.2v.3") },
  { to: "/evaluation", label: "Evaluation", icon: icon("M2 14V2M2 14h12M5 11l3-4 2 2 4-5") },
  { to: "/network", label: "Network", icon: icon("M4 4m-2 0a2 2 0 1 0 4 0a2 2 0 1 0-4 0M12 4m-2 0a2 2 0 1 0 4 0a2 2 0 1 0-4 0M8 12m-2 0a2 2 0 1 0 4 0a2 2 0 1 0-4 0M5.5 5.5 7 10.5M10.5 5.5 9 10.5M6 4h4") },
  { to: "/system", label: "System", icon: icon("M8 5.5a2.5 2.5 0 1 0 0 5a2.5 2.5 0 0 0 0-5zM8 1v2M8 13v2M1 8h2M13 8h2M3 3l1.4 1.4M11.6 11.6 13 13M3 13l1.4-1.4M11.6 4.4 13 3") },
];

const TITLES: Record<string, string> = {
  "": "Overview",
  traffic: "Traffic explorer",
  alerts: "Alerts",
  evaluation: "Model evaluation",
  network: "Network relationships",
  system: "System",
};

function SourceBanner() {
  const overview = useAsync(() => api.overview(), []);
  const meta = useAsync(() => api.meta(), []);
  const run = overview.data?.runs[0];
  const span = overview.data?.observed_span;
  return (
    <div className="source-banner" role="note">
      {DATA_MODE === "static" ? (
        <>
          <strong>Static snapshot</strong> of an offline evaluation run, not live monitoring.
          {meta.data && ` Includes ${count(meta.data.flows_included)} of ${count(meta.data.flows_total)} flows and ${count(meta.data.alerts_included)} of ${count(meta.data.alerts_total)} detection events.`}
        </>
      ) : (
        <>
          <strong>Offline analysis.</strong> Results come from recorded flow files processed by the
          pipeline; nothing is captured live.
        </>
      )}
      {run && (
        <>
          {" "}Source <span className="mono">{run.source}</span> ({run.dataset})
          {span?.first && <>, dataset time <span className="mono">{span.first}</span> to <span className="mono">{span.last}</span></>}.
        </>
      )}
    </div>
  );
}

function Layout() {
  const location = useLocation();
  const section = location.pathname.split("/")[1] ?? "";
  const title = location.pathname.startsWith("/alerts/") ? "Investigation" : TITLES[section] ?? "SentinelAI";
  return (
    <div className="shell">
      <a className="skip" href="#content" onClick={(e) => { e.preventDefault(); document.getElementById("content")?.focus(); }}>
        Skip to content
      </a>
      <nav className="sidebar" aria-label="Main">
        <div className="brand">
          <svg className="brand-mark" viewBox="0 0 16 16" aria-hidden="true">
            <path d="M8 1 14 3.5v4.2c0 3.4-2.5 6.1-6 7.3-3.5-1.2-6-3.9-6-7.3V3.5z" fill="none" stroke="var(--accent)" strokeWidth="1.5" />
            <path d="M4.5 8.5h2l1-2 1.5 4 1-2h1.5" fill="none" stroke="var(--text)" strokeWidth="1.2" />
          </svg>
          <div>
            SentinelAI
            <small>flow intrusion detection</small>
          </div>
        </div>
        {NAV.map((n) => (
          <NavLink key={n.to} to={n.to} end={n.end} className="nav-link">
            {n.icon}
            {n.label}
          </NavLink>
        ))}
        <div className="sidebar-footer">{DATA_MODE === "static" ? "Static snapshot" : "Live API"}</div>
      </nav>
      <div className="main">
        <header className="topbar">
          <h1>{title}</h1>
          <div className="spacer" />
        </header>
        <main className="content" id="content" tabIndex={-1}>
          <SourceBanner />
          <Routes>
            <Route path="/" element={<Overview />} />
            <Route path="/traffic" element={<Traffic />} />
            <Route path="/alerts" element={<Alerts />} />
            <Route path="/alerts/:id" element={<Investigation />} />
            <Route path="/evaluation" element={<Evaluation />} />
            <Route path="/network" element={<Network />} />
            <Route path="/system" element={<System />} />
            <Route path="*" element={<div className="empty">Page not found.</div>} />
          </Routes>
          <footer className="foot">
            <p>
              {DATA_MODE === "static" && <><a href="../">SentinelAI project page</a> · </>}
              code under Apache-2.0 · datasets keep their own terms
            </p>
            <DatasetCitation className="cite" />
          </footer>
        </main>
      </div>
    </div>
  );
}

export function App() {
  return (
    <HashRouter>
      <Layout />
    </HashRouter>
  );
}
