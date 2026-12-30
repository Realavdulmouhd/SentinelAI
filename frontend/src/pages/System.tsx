import { api, DATA_MODE } from "../api";
import { DatasetCitation } from "../components/citation";
import { Failure, Loading, Panel, useAsync } from "../components/ui";
import { count } from "../format";

export function System() {
  const health = useAsync(() => api.health(), []);
  const meta = useAsync(() => api.meta(), []);
  if (health.error) return <Failure error={health.error} />;
  if (health.loading && !health.data) return <Loading />;
  const h = health.data;
  if (!h) return null;
  return (
    <div className="grid grid-2">
      <Panel title="Service health">
        <dl className="kv">
          <dt>Data mode</dt><dd>{DATA_MODE === "static" ? "static snapshot" : "live API"}</dd>
          <dt>API status</dt><dd className={h.status === "ok" ? "ok" : "bad"}>{h.status}</dd>
          <dt>Server version</dt><dd>{h.version}</dd>
          <dt>Database schema</dt><dd>v{h.database_schema}</dd>
          <dt>Model loaded</dt><dd className={h.model_loaded ? "ok" : "warn"}>{h.model_loaded ? h.model_version : "no"}</dd>
          <dt>Stored flows</dt><dd>{count(h.flows)}</dd>
          <dt>Last run</dt><dd>{h.last_run ? `${h.last_run.status} · ${h.last_run.finished_at ?? "running"}` : "none"}</dd>
        </dl>
      </Panel>
      {meta.data && (
        <Panel title="Snapshot contents">
          <dl className="kv">
            <dt>Generated</dt><dd>{meta.data.generated_at}</dd>
            <dt>Flows</dt><dd>{count(meta.data.flows_included)} of {count(meta.data.flows_total)}</dd>
            <dt>Flow sampling</dt><dd>{meta.data.flow_sampling}</dd>
            <dt>Alerts</dt><dd>{count(meta.data.alerts_included)} of {count(meta.data.alerts_total)}</dd>
            <dt>Alert sampling</dt><dd>{meta.data.alert_sampling}</dd>
          </dl>
        </Panel>
      )}
      <Panel title="Dataset">
        <DatasetCitation className="cite-text" />
      </Panel>
    </div>
  );
}
