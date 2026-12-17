import { useState } from "react";

import { api, type Experiment } from "../api";
import { HBars, LineChart, Matrix, type Series } from "../components/charts";
import { Empty, Failure, Kpi, Loading, Panel, useAsync } from "../components/ui";
import { count, duration, fixed, label, pct } from "../format";

const MODEL_COLORS: Record<string, string> = {
  lightgbm: "var(--accent)",
  random_forest: "var(--medium)",
  logistic_regression: "var(--uncertain)",
};

export function Evaluation() {
  const list = useAsync(() => api.experiments(), []);
  const [chosen, setChosen] = useState<string | null>(null);
  const id = chosen ?? list.data?.[0]?.experiment_id ?? null;
  const detail = useAsync(() => (id ? api.experiment(id) : Promise.resolve(null)), [id]);

  if (list.error) return <Failure error={list.error} />;
  if (list.loading && !list.data) return <Loading />;
  if (!list.data?.length) {
    return (
      <Empty>
        No experiment records. Train with <span className="mono">sentinelai train</span> and load the
        record with <span className="mono">sentinelai import-experiment</span>.
      </Empty>
    );
  }
  return (
    <>
      <Panel title="Experiment history">
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>Created</th><th>Kind</th><th>Experiment</th><th>Model version</th><th>Dataset</th><th className="num">PR-AUC</th><th className="num">Recall @ threshold</th><th className="num">FPR @ threshold</th></tr>
            </thead>
            <tbody>
              {list.data.map((e) => (
                <tr key={e.experiment_id} className={`clickable ${e.experiment_id === id ? "selected" : ""}`} onClick={() => setChosen(e.experiment_id)}>
                  <td className="mono">{e.created_at.slice(0, 19).replace("T", " ")}</td>
                  <td>{label(e.kind)}</td>
                  <td className="mono faint">{e.experiment_id.slice(0, 8)}</td>
                  <td className="mono">{e.model_version}</td>
                  <td>{e.dataset}</td>
                  <td className="num">{fixed(e.pr_auc, 4)}</td>
                  <td className="num">{pct(e.recall, 2)}</td>
                  <td className="num">{pct(e.false_positive_rate, 3)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
      {detail.error && <Failure error={detail.error} />}
      {detail.data && <ExperimentView e={detail.data} />}
    </>
  );
}

function ExperimentView({ e }: { e: Experiment }) {
  const detector = e.models[e.detector];
  if (!detector) return <Empty>Record lacks results for its detector.</Empty>;
  const at = detector.test.at_threshold;
  const models = Object.entries(e.models);

  const roc: Series[] = models.map(([name, m]) => ({
    name: label(name),
    color: MODEL_COLORS[name] ?? "var(--text)",
    points: m.test.roc_curve.fpr.map((x, i) => [Math.max(x, 1e-6), m.test.roc_curve.tpr[i] ?? 0]),
  }));
  const pr: Series[] = models.map(([name, m]) => ({
    name: label(name),
    color: MODEL_COLORS[name] ?? "var(--text)",
    points: m.test.pr_curve.recall.map((x, i) => [x, m.test.pr_curve.precision[i] ?? 0]),
  }));
  const cal = detector.calibration;
  const reliability: Series[] = cal
    ? [
        { name: "raw", color: "var(--text-muted)", dashed: true, points: cal.reliability_raw.map((b) => [b.mean_score, b.observed_rate]) },
        { name: "isotonic", color: "var(--accent)", points: cal.reliability_calibrated.map((b) => [b.mean_score, b.observed_rate]) },
      ]
    : [];
  const sweep = detector.test.threshold_sweep;

  return (
    <>
      <div className="kpis">
        <Kpi title="Recall @ alert threshold" value={pct(at.recall, 2)} sub={`threshold ${fixed(at.threshold, 4)}`} />
        <Kpi title="False-positive rate" value={pct(at.false_positive_rate, 3)} sub={`${count(Math.round(at.false_alerts_per_million_benign))} per million benign flows`} />
        <Kpi title="Precision" value={pct(at.precision, 2)} />
        <Kpi title="PR-AUC" value={fixed(detector.test.pr_auc, 4)} />
        <Kpi title="MCC" value={fixed(at.mcc, 4)} />
        <Kpi title="Inference" value={detector.inference ? `${detector.inference.microseconds_per_flow.toFixed(2)} µs` : "–"} sub="per flow, batch, one process" />
      </div>

      <Panel title="Model comparison" aside="held-out test partition; LightGBM at its validation-chosen threshold, baselines at 0.5">
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>Model</th><th className="num">Train rows</th><th className="num">Train time</th><th className="num">ROC-AUC</th><th className="num">PR-AUC</th><th className="num">Threshold</th><th className="num">Precision</th><th className="num">Recall</th><th className="num">F1</th><th className="num">Macro F1</th><th className="num">FPR</th><th className="num">FNR</th><th className="num">MCC</th></tr>
            </thead>
            <tbody>
              {models.map(([name, m]) => (
                <tr key={name}>
                  <td>{label(name)}{name === e.detector && <span className="faint"> · served</span>}</td>
                  <td className="num">{count(m.train_rows)}</td>
                  <td className="num">{duration(m.train_seconds * 1e6)}</td>
                  <td className="num">{fixed(m.test.roc_auc, 4)}</td>
                  <td className="num">{fixed(m.test.pr_auc, 4)}</td>
                  <td className="num">{fixed(m.test.at_threshold.threshold, 3)}</td>
                  <td className="num">{pct(m.test.at_threshold.precision, 2)}</td>
                  <td className="num">{pct(m.test.at_threshold.recall, 2)}</td>
                  <td className="num">{fixed(m.test.at_threshold.f1, 4)}</td>
                  <td className="num">{fixed(m.test.at_threshold.macro_f1, 4)}</td>
                  <td className="num">{pct(m.test.at_threshold.false_positive_rate, 3)}</td>
                  <td className="num">{pct(m.test.at_threshold.false_negative_rate, 2)}</td>
                  <td className="num">{fixed(m.test.at_threshold.mcc, 4)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      <div className="grid grid-2">
        <Panel title="ROC curve" aside="log-scaled false-positive rate">
          <LineChart
            ariaLabel="ROC curves"
            series={roc}
            x={{ min: 1e-5, max: 1, log: true, label: "false-positive rate", ticks: [1e-5, 1e-4, 1e-3, 1e-2, 1e-1, 1], format: (v) => v.toExponential(0) }}
            y={{ min: 0, max: 1, label: "true-positive rate", ticks: [0, 0.25, 0.5, 0.75, 1] }}
            markers={[{ x: Math.max(at.false_positive_rate, 1e-5), label: "operating point" }]}
          />
        </Panel>
        <Panel title="Precision–recall curve">
          <LineChart
            ariaLabel="Precision-recall curves"
            series={pr}
            x={{ min: 0, max: 1, label: "recall", ticks: [0, 0.25, 0.5, 0.75, 1] }}
            y={{ min: 0, max: 1, label: "precision", ticks: [0, 0.25, 0.5, 0.75, 1] }}
          />
        </Panel>
        <Panel title="Calibration" aside={cal ? `ECE raw ${fixed(cal.ece_raw, 4)} · isotonic ${fixed(cal.ece_calibrated, 4)}` : undefined}>
          {cal ? (
            <LineChart
              ariaLabel="Reliability diagram"
              series={reliability}
              diagonal
              x={{ min: 0, max: 1, label: "mean predicted score", ticks: [0, 0.25, 0.5, 0.75, 1] }}
              y={{ min: 0, max: 1, label: "observed attack rate", ticks: [0, 0.25, 0.5, 0.75, 1] }}
            />
          ) : (
            <Empty>No calibration data in this record.</Empty>
          )}
        </Panel>
        <Panel title="Threshold analysis" aside="calibrated score, test partition">
          <LineChart
            ariaLabel="Recall and false-positive rate by threshold"
            series={[
              { name: "recall", color: "var(--benign)", points: sweep.map((s) => [s.threshold, s.recall]) },
              { name: "false-positive rate ×100", color: "var(--critical)", points: sweep.map((s) => [s.threshold, Math.min(s.false_positive_rate * 100, 1)]) },
            ]}
            x={{ min: 0, max: 1, label: "threshold", ticks: [0, 0.25, 0.5, 0.75, 1] }}
            y={{ min: 0, max: 1, label: "rate", ticks: [0, 0.25, 0.5, 0.75, 1] }}
            markers={[{ x: at.threshold, label: "alert" }]}
          />
        </Panel>
      </div>

      <div className="grid grid-3">
        <Panel title="Detection by category" aside="share of test flows flagged">
          <HBars
            rows={detector.test.per_category.map((c) => ({
              label: label(c.category),
              value: c.flagged_fraction,
              color: c.category === "benign" ? "var(--critical)" : "var(--benign)",
              title: `${count(c.support)} flows`,
            }))}
            format={(v) => pct(v, 2)}
          />
          <p className="note">For benign this is the false-positive rate; for attack categories it is recall. Categories with few flows give unstable estimates: {detector.test.per_category.filter((c) => c.support < 500).map((c) => `${label(c.category)} (${c.support})`).join(", ") || "none here"}.</p>
        </Panel>
        <Panel title="Confusion at alert threshold">
          <Matrix title="Binary confusion matrix" labels={["benign", "attack"]} rows={[[at.confusion.tn, at.confusion.fp], [at.confusion.fn, at.confusion.tp]]} />
        </Panel>
        <Panel title="Feature importance" aside="LightGBM gain, top 12">
          <HBars rows={(detector.feature_importance ?? []).slice(0, 12).map((f) => ({ label: f.feature, value: f.gain }))} />
        </Panel>
      </div>

      {(e.categorizer.test_unseen_categories?.length ?? 0) > 0 && (
        <p className="note">
          Test attack categories absent from training, so the categorizer cannot name them:{" "}
          {e.categorizer.test_unseen_categories?.map(label).join(", ")}. Detection of these flows
          is reported in the per-category panel.
        </p>
      )}
      {e.categorizer.test_confusion && (
        <Panel title="Attack categorizer" aside={`macro F1 ${fixed(e.categorizer.test_macro_f1, 4)} on ${count(e.categorizer.test_support)} attack flows`}>
          <Matrix title="Category confusion matrix" labels={e.categorizer.categories.map(label)} rows={e.categorizer.test_confusion} />
        </Panel>
      )}

      <div className="grid grid-2">
        <Panel title="Data and split">
          <dl className="kv">
            <dt>Dataset</dt><dd>{e.dataset.name}</dd>
            {e.dataset.manifest && (<><dt>Source</dt><dd>{e.dataset.manifest.source}</dd><dt>Retrieved</dt><dd>{e.dataset.manifest.retrieved}</dd></>)}
            <dt>Split</dt><dd>{label(e.split.method)}{e.split.holdout_date ? ` (test day ${e.split.holdout_date})` : ""}, {String(e.dataset.split?.block_seconds ?? "")} s blocks</dd>
            <dt>Features</dt><dd>{e.features.used.length} used · {e.features.dropped_constant.length} constant dropped</dd>
          </dl>
          <div className="table-wrap" style={{ marginTop: 10 }}>
            <table>
              <thead><tr><th>Partition</th><th className="num">Flows</th><th>Categories</th></tr></thead>
              <tbody>
                {Object.entries(e.split.partitions).map(([name, p]) => (
                  <tr key={name}>
                    <td>{name}</td>
                    <td className="num">{count(p.rows)}</td>
                    <td className="mono faint" style={{ whiteSpace: "normal" }}>{Object.entries(p.categories).map(([c, n]) => `${c} ${count(n)}`).join(" · ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
        <Panel title="Input cleaning" aside="rows removed per source file">
          {e.dataset.load_reports?.length ? (
            <div className="table-wrap">
              <table>
                <thead><tr><th>Day</th><th className="num">Read</th><th className="num">Headers</th><th className="num">Non-finite</th><th className="num">Negative</th><th className="num">Duplicates</th><th className="num">Quarantined</th><th className="num">Kept</th></tr></thead>
                <tbody>
                  {e.dataset.load_reports.map((r) => (
                    <tr key={r.source}>
                      <td className="mono">{r.source.split("_")[0]?.split("-").slice(1).join("-")}</td>
                      <td className="num">{count(r.rows_read)}</td>
                      <td className="num">{count(r.repeated_header_rows)}</td>
                      <td className="num">{count(r.non_finite_rows)}</td>
                      <td className="num">{count(r.negative_rows)}</td>
                      <td className="num">{count(r.duplicate_rows)}</td>
                      <td className="num">{count(r.quarantined_rows ?? 0)}</td>
                      <td className="num">{count(r.rows_kept)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <Empty>No cleaning report in this record.</Empty>
          )}
          <dl className="kv" style={{ marginTop: 10 }}>
            <dt>Total time</dt><dd>{duration(e.resources.total_seconds * 1e6)}</dd>
            <dt>Peak memory</dt><dd>{count(Math.round(e.resources.peak_rss_mb))} MiB</dd>
            <dt>Environment</dt><dd>Python {e.environment.python} · {e.environment.threads} threads · {Object.entries(e.environment.packages).map(([k, v]) => `${k} ${v}`).join(", ")}</dd>
            <dt>Commit</dt><dd>{e.environment.git_commit ?? "unknown"}</dd>
          </dl>
        </Panel>
      </div>
    </>
  );
}
