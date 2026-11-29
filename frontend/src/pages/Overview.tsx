import { Link } from "react-router-dom";

import { api, type Severity } from "../api";
import { HBars, Timeline } from "../components/charts";
import { Empty, Failure, Kpi, Loading, Panel, useAsync } from "../components/ui";
import { bytes, compact, count, duration, label, pct, protocolName } from "../format";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

export function Overview() {
  const { data, error, loading } = useAsync(() => api.overview(), []);
  if (error) return <Failure error={error} />;
  if (loading && !data) return <Loading />;
  if (!data) return null;

  if (data.flows.total === 0) {
    return (
      <Empty>
        No flows have been processed. Run <span className="mono">sentinelai ingest</span> to score a
        flow file; the overview reports only stored results.
      </Empty>
    );
  }

  const f = data.flows;
  const lastRun = data.runs.find((r) => r.status === "completed");
  const throughput = lastRun?.seconds ? lastRun.flows / lastRun.seconds : null;

  // Ground truth comes from the dataset's labels and is available only for labelled sources.
  const truth = (verdict: string, benign: number) =>
    data.ground_truth.find((g) => g.verdict === verdict && g.truth_benign === benign)?.n ?? 0;
  const labelled = data.ground_truth.reduce((s, g) => s + g.n, 0);
  const falseAlerts = truth("model_alert", 1);
  const missed = truth("benign", 0);
  const attacks = data.ground_truth.filter((g) => g.truth_benign === 0).reduce((s, g) => s + g.n, 0);

  return (
    <>
      <div className="kpis">
        <Kpi title="Flows processed" value={compact(f.total)} sub={`${count(f.total)} flows`} />
        <Kpi title="Model alerts" value={compact(f.model_alert)} sub={pct(f.model_alert / f.total, 2) + " of flows"} tone="sev-high" />
        <Kpi title="Uncertain" value={compact(f.uncertain)} sub="between thresholds" tone="v-uncertain" />
        <Kpi title="Open alerts" value={compact(data.alerts.open)} sub="new · investigating · unresolved" />
        <Kpi title="Ingest throughput" value={throughput ? `${compact(throughput)}/s` : "–"} sub={lastRun ? `last run ${duration((lastRun.seconds ?? 0) * 1e6)}` : "no completed run"} />
        <Kpi title="Model" value={<span style={{ fontSize: 13 }}>{data.model?.model_version ?? "none loaded"}</span>} sub={data.model ? `alert ≥ ${data.model.thresholds.alert.toFixed(3)}` : undefined} />
      </div>

      <Panel
        title="Flow timeline"
        aside={
          <span className="legend">
            <span><i style={{ background: "#2b3a4c" }} />flows</span>
            <span><i style={{ background: "var(--uncertain)" }} />uncertain</span>
            <span><i style={{ background: "var(--high)" }} />model alerts</span>
            <span className="mono">{data.timeline.bucket_seconds / 60}-min buckets · log scale · dataset clock</span>
          </span>
        }
      >
        <Timeline points={data.timeline.points} ariaLabel="Flows and alerts over time" />
      </Panel>

      <div className="grid grid-3">
        <Panel title="Alert severity">
          <HBars
            rows={SEVERITIES.map((s) => ({ label: s, value: data.alerts.by_severity[s] ?? 0, color: `var(--${s})` }))}
            format={count}
          />
          <p className="note">Severity follows the predicted category; see docs/detection.md.</p>
        </Panel>
        <Panel title="Predicted category">
          {Object.keys(data.alerts.by_category).length ? (
            <HBars rows={Object.entries(data.alerts.by_category).map(([k, v]) => ({ label: label(k), value: v }))} format={count} />
          ) : (
            <Empty>No model alerts.</Empty>
          )}
        </Panel>
        <Panel title="Review status">
          <HBars
            rows={(["new", "investigating", "unresolved", "benign", "confirmed"] as const).map((s) => ({
              label: s,
              value: data.alerts.by_review_status[s] ?? 0,
            }))}
            format={count}
          />
        </Panel>
      </div>

      <div className="grid grid-main">
        <Panel title="Top destination services" aside="by flow count">
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Port</th>
                  <th>Protocol</th>
                  <th className="num">Flows</th>
                  <th className="num">Model alerts</th>
                  <th className="num">Alert share</th>
                </tr>
              </thead>
              <tbody>
                {data.top_ports.map((p) => (
                  <tr key={`${p.dst_port}/${p.protocol}`}>
                    <td className="mono">
                      <Link to={`/traffic?dst_port=${p.dst_port}&protocol=${p.protocol}`}>{p.dst_port}</Link>
                    </td>
                    <td>{protocolName(p.protocol)}</td>
                    <td className="num">{count(p.flows)}</td>
                    <td className="num">{count(p.alerts)}</td>
                    <td className="num">{pct(p.alerts / p.flows)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
        <Panel title="Protocols">
          <HBars rows={data.protocols.map((p) => ({ label: protocolName(p.protocol), value: p.flows, title: bytes(p.bytes) }))} format={count} />
        </Panel>
      </div>

      {labelled > 0 && (
        <Panel title="Verdicts against dataset labels" aside="evaluation only: labels come from the dataset, not from detection">
          <div className="kpis">
            <Kpi title="Labelled flows" value={compact(labelled)} />
            <Kpi title="Alerts on benign-labelled flows" value={count(falseAlerts)} sub={`${pct(falseAlerts / Math.max(f.model_alert, 1), 2)} of model alerts`} tone={falseAlerts ? "warn" : "ok"} />
            <Kpi title="Attack flows scored benign" value={count(missed)} sub={`${pct(missed / Math.max(attacks, 1), 2)} of attack-labelled flows`} tone={missed ? "warn" : "ok"} />
            <Kpi title="Attack flows marked uncertain" value={count(truth("uncertain", 0))} />
          </div>
        </Panel>
      )}

      <Panel title="Processing runs">
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Started</th>
                <th>Source</th>
                <th>Model</th>
                <th>Status</th>
                <th className="num">Flows</th>
                <th className="num">Events</th>
                <th className="num">Duration</th>
              </tr>
            </thead>
            <tbody>
              {data.runs.map((r) => (
                <tr key={r.run_id}>
                  <td className="mono">{r.started_at.slice(0, 19).replace("T", " ")}</td>
                  <td className="mono">{r.source}</td>
                  <td className="mono">{r.model_version}</td>
                  <td className={r.status === "completed" ? "ok" : r.status === "failed" ? "bad" : "warn"}>{r.status}</td>
                  <td className="num">{count(r.flows)}</td>
                  <td className="num">{count(r.events)}</td>
                  <td className="num">{r.seconds ? duration(r.seconds * 1e6) : "–"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </>
  );
}
