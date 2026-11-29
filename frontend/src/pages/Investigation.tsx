import { useState } from "react";
import { Link, useParams } from "react-router-dom";

import { type AlertDetail, api, ApiError, DATA_MODE, type ReviewStatus } from "../api";
import { DivergingBars } from "../components/charts";
import { Badge, Empty, Failure, Loading, Panel, useAsync } from "../components/ui";
import { bytes, count, duration, fixed, label, pct, protocolName } from "../format";

// Mirrors store.TRANSITIONS on the server, which remains the authority.
const TRANSITIONS: Record<ReviewStatus, ReviewStatus[]> = {
  new: ["investigating", "benign", "confirmed", "unresolved"],
  investigating: ["benign", "confirmed", "unresolved"],
  unresolved: ["investigating", "benign", "confirmed"],
  benign: ["investigating"],
  confirmed: ["investigating"],
};

export function Investigation() {
  const { id = "" } = useParams();
  const { data, error, loading, reload } = useAsync(() => api.alert(id), [id]);
  if (error) {
    return error instanceof ApiError && error.status === 404 ? (
      <Empty>Detection event {id} does not exist{DATA_MODE === "static" ? " in this snapshot" : ""}.</Empty>
    ) : (
      <Failure error={error} />
    );
  }
  if (loading && !data) return <Loading />;
  if (!data) return null;
  return <EventView event={data} onReviewed={reload} />;
}

function EventView({ event, onReviewed }: { event: AlertDetail; onReviewed: () => void }) {
  const flow = event.flow;
  const thresholds = event.thresholds;
  return (
    <>
      <div className="panel" style={{ display: "flex", flexWrap: "wrap", gap: 18, alignItems: "center" }}>
        <div>
          <div className="muted mono" style={{ fontSize: 11 }}>{event.event_id}</div>
          <h1>
            {label(event.predicted_category) !== "–" ? label(event.predicted_category) : "Unclassified"} on{" "}
            <span className="mono">{flow.dst_port}/{protocolName(flow.protocol)}</span>
          </h1>
        </div>
        <Badge kind="sev" value={event.severity} />
        <Badge kind="v" value={event.verdict} />
        <Badge kind="st" value={event.review_status} />
        <div className="spacer" style={{ flex: 1 }} />
        <dl className="kv">
          <dt>Observed</dt><dd>{event.observed_at}</dd>
          <dt>Model</dt><dd>{event.model_version}</dd>
          <dt>Source</dt><dd>{event.source}</dd>
        </dl>
      </div>

      <div className="grid grid-main">
        <Panel title="Model output">
          <ScoreMeter score={event.score} alert={thresholds?.alert ?? event.threshold} uncertain={thresholds?.uncertain} />
          <dl className="kv">
            <dt>Calibrated score</dt><dd>{fixed(event.score, 4)}</dd>
            <dt>Raw detector score</dt><dd>{fixed(event.raw_score, 4)}</dd>
            <dt>Alert threshold</dt><dd>{fixed(event.threshold, 4)}</dd>
            {thresholds && (<><dt>Uncertain threshold</dt><dd>{fixed(thresholds.uncertain, 4)}</dd></>)}
            <dt>Predicted category</dt>
            <dd>{label(event.predicted_category)} {event.category_confidence !== null && `(${pct(event.category_confidence)} categorizer confidence)`}</dd>
          </dl>
          <p className="note">
            The calibrated score is an isotonic-regression estimate fitted on validation flows from the
            training dataset. It is not a probability that an incident occurred, and it degrades on
            traffic unlike the training data.
          </p>
        </Panel>
        <ReviewPanel event={event} onReviewed={onReviewed} />
      </div>

      <Panel title="Contributing features" aside="TreeSHAP contributions to the detector's log-odds">
        {event.attributions?.length ? (
          <>
            <DivergingBars
              rows={event.attributions.map((a) => ({
                label: a.feature,
                value: a.contribution,
                detail: `value ${a.value}`,
              }))}
            />
            <div className="table-wrap" style={{ marginTop: 12 }}>
              <table>
                <thead>
                  <tr>
                    <th>Feature</th>
                    <th className="num">This flow</th>
                    <th className="num">Benign median</th>
                    <th className="num">Benign p95</th>
                    <th className="num">Contribution</th>
                  </tr>
                </thead>
                <tbody>
                  {event.attributions.map((a) => {
                    const ref = event.benign_reference?.[a.feature];
                    return (
                      <tr key={a.feature}>
                        <td className="mono">{a.feature}</td>
                        <td className="num">{a.value.toLocaleString(undefined, { maximumFractionDigits: 2 })}</td>
                        <td className="num faint">{ref ? ref.median.toLocaleString(undefined, { maximumFractionDigits: 2 }) : "–"}</td>
                        <td className="num faint">{ref ? ref.p95.toLocaleString(undefined, { maximumFractionDigits: 2 }) : "–"}</td>
                        <td className={`num ${a.contribution > 0 ? "sev-high" : "v-benign"}`}>{a.contribution.toFixed(3)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <p className="note">
              Positive values push the detector toward an attack verdict. Benign reference values come
              from the benign flows of the training partition.
              {event.benign_reference === null && " Reference values are unavailable because this event was scored by a model other than the one loaded."}
            </p>
          </>
        ) : (
          <Empty>No attribution data was stored for this event.</Empty>
        )}
      </Panel>

      <div className="grid grid-2">
        <Panel title="Flow">
          <dl className="kv">
            <dt>Flow ID</dt><dd>{flow.flow_id}</dd>
            <dt>Duration</dt><dd>{duration(flow.duration_us)}</dd>
            <dt>Forward</dt><dd>{count(flow.fwd_packets)} pkts · {bytes(flow.fwd_bytes)}</dd>
            <dt>Backward</dt><dd>{count(flow.bwd_packets)} pkts · {bytes(flow.bwd_bytes)}</dd>
            <dt>Dataset label</dt><dd>{flow.ground_truth ?? "unlabelled"} <span className="faint">(evaluation only)</span></dd>
          </dl>
        </Panel>
        <Panel title="All feature values">
          <div className="table-wrap" style={{ maxHeight: 260, overflowY: "auto" }}>
            <table>
              <tbody>
                {Object.entries(event.features).map(([k, v]) => (
                  <tr key={k}><td className="mono">{k}</td><td className="num">{v.toLocaleString(undefined, { maximumFractionDigits: 3 })}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      </div>

      <Panel title="Related flows" aside={`same service within ±${event.related_flows.window_seconds} s`}>
        {event.related_flows.items.length === 0 ? (
          <Empty>No other flows to this service in the window.</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>Observed</th><th>Flow</th><th className="num">Duration</th><th className="num">Pkts fwd/bwd</th><th className="num">Score</th><th>Verdict</th><th>Dataset label</th></tr>
              </thead>
              <tbody>
                {event.related_flows.items.map((f) => (
                  <tr key={f.flow_id}>
                    <td className="mono">{f.observed_at}</td>
                    <td className="mono faint">{f.flow_id}</td>
                    <td className="num">{duration(f.duration_us)}</td>
                    <td className="num">{count(f.fwd_packets)} / {count(f.bwd_packets)}</td>
                    <td className="num">{fixed(f.score)}</td>
                    <td><Badge kind="v" value={f.verdict} /></td>
                    <td className="mono faint">{f.ground_truth ?? "–"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      <p><Link to="/alerts">← Alert queue</Link></p>
    </>
  );
}

function ScoreMeter({ score, alert, uncertain }: { score: number; alert: number; uncertain?: number }) {
  const color = score >= alert ? "var(--high)" : "var(--uncertain)";
  return (
    <div className="score-meter" aria-label={`score ${score.toFixed(3)}`}>
      <div className="fill" style={{ width: `${score * 100}%`, background: color }} />
      {uncertain !== undefined && (
        <div className={`tick below ${uncertain < 0.1 ? "start" : ""}`} style={{ left: `${uncertain * 100}%` }}><span>uncertain {fixed(uncertain, 3)}</span></div>
      )}
      <div className={`tick ${alert < 0.1 ? "start" : alert > 0.9 ? "end" : ""}`} style={{ left: `${alert * 100}%` }}><span>alert {fixed(alert, 3)}</span></div>
    </div>
  );
}

function ReviewPanel({ event, onReviewed }: { event: AlertDetail; onReviewed: () => void }) {
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const submit = async (status: ReviewStatus) => {
    setBusy(true);
    setMessage(null);
    try {
      await api.review(event.event_id, status, note);
      setNote("");
      onReviewed();
    } catch (e) {
      setMessage((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  const readOnly = DATA_MODE === "static";
  return (
    <Panel title="Analyst review">
      {readOnly && <p className="note">Reviews are disabled in the static snapshot.</p>}
      <textarea
        placeholder="Note for the review record"
        value={note}
        maxLength={2000}
        disabled={readOnly}
        onChange={(e) => setNote(e.target.value)}
      />
      <div className="filters" style={{ marginTop: 8 }}>
        {TRANSITIONS[event.review_status].map((s) => (
          <button key={s} disabled={busy || readOnly} onClick={() => submit(s)}>
            Mark {s}
          </button>
        ))}
      </div>
      {message && <p className="error">{message}</p>}
      <h3 style={{ marginTop: 14 }}>History</h3>
      {event.reviews.length === 0 ? (
        <p className="note">No reviews yet.</p>
      ) : (
        <table>
          <tbody>
            {event.reviews.map((r) => (
              <tr key={r.review_id}>
                <td className="mono faint">{r.created_at.slice(0, 19)}</td>
                <td><Badge kind="st" value={r.from_status} /> → <Badge kind="st" value={r.to_status} /></td>
                <td style={{ whiteSpace: "normal" }}>{r.note}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Panel>
  );
}
