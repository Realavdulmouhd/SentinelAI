import { useNavigate, useSearchParams } from "react-router-dom";

import { type AlertQuery, api, type ReviewStatus, type Severity } from "../api";
import { Badge, Empty, Failure, Loading, Pager, Panel, useAsync } from "../components/ui";
import { count, fixed, label, pct, protocolName } from "../format";

const PAGE_SIZE = 50;

export function Alerts() {
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const q: AlertQuery = {
    severity: (params.get("severity") as Severity | null) ?? undefined,
    status: (params.get("status") as ReviewStatus | null) ?? undefined,
    verdict: (params.get("verdict") as AlertQuery["verdict"] | null) ?? undefined,
    category: params.get("category") ?? undefined,
    sort: params.get("sort") === "score" ? "score" : "observed_at",
    order: params.get("order") === "asc" ? "asc" : "desc",
    page: Number(params.get("page") ?? 1) || 1,
    page_size: PAGE_SIZE,
  };
  const { data, error, loading } = useAsync(() => api.alerts(q), [params.toString()]);
  const overview = useAsync(() => api.overview(), []);
  const categories = Object.keys(overview.data?.alerts.by_category ?? {});

  const update = (key: string, value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    if (key !== "page") next.delete("page");
    setParams(next);
  };

  return (
    <>
      <Panel title="Alert queue">
        <div className="filters">
          <label className="field">
            Severity
            <select value={q.severity ?? ""} onChange={(e) => update("severity", e.target.value)}>
              <option value="">any</option>
              {["critical", "high", "medium", "low"].map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
          </label>
          <label className="field">
            Review status
            <select value={q.status ?? ""} onChange={(e) => update("status", e.target.value)}>
              <option value="">any</option>
              {["new", "investigating", "unresolved", "benign", "confirmed"].map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
          </label>
          <label className="field">
            Verdict
            <select value={q.verdict ?? ""} onChange={(e) => update("verdict", e.target.value)}>
              <option value="">any</option>
              <option value="model_alert">model alert</option>
              <option value="uncertain">uncertain</option>
            </select>
          </label>
          <label className="field">
            Predicted category
            <select value={q.category ?? ""} onChange={(e) => update("category", e.target.value)}>
              <option value="">any</option>
              {categories.map((c) => (
                <option key={c} value={c}>
                  {label(c)}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            Sort
            <select value={`${q.sort}:${q.order}`} onChange={(e) => {
              const [sort, order] = e.target.value.split(":");
              const next = new URLSearchParams(params);
              next.set("sort", sort ?? "observed_at");
              next.set("order", order ?? "desc");
              next.delete("page");
              setParams(next);
            }}>
              <option value="observed_at:desc">newest first</option>
              <option value="observed_at:asc">oldest first</option>
              <option value="score:desc">highest score</option>
              <option value="score:asc">lowest score</option>
            </select>
          </label>
        </div>
        <p className="note">
          A model alert is a prediction. Only an analyst review sets an event to confirmed or benign.
        </p>
      </Panel>

      <Panel title="Detection events" aside={data ? `${count(data.total)} matching` : undefined}>
        {error && <Failure error={error} />}
        {loading && !data && <Loading />}
        {data && data.total === 0 && <Empty>No detection events match these filters.</Empty>}
        {data && data.total > 0 && (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Observed</th>
                    <th>Severity</th>
                    <th>Verdict</th>
                    <th>Predicted category</th>
                    <th className="num">Score</th>
                    <th className="num">Threshold</th>
                    <th>Service</th>
                    <th>Status</th>
                    <th>Dataset label</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((a) => (
                    <tr key={a.event_id} className="clickable" onClick={() => navigate(`/alerts/${a.event_id}`)}>
                      <td className="mono">{a.observed_at}</td>
                      <td><Badge kind="sev" value={a.severity} /></td>
                      <td><Badge kind="v" value={a.verdict} /></td>
                      <td>
                        {label(a.predicted_category)}{" "}
                        {a.category_confidence !== null && <span className="faint mono">{pct(a.category_confidence, 0)}</span>}
                      </td>
                      <td className="num">{fixed(a.score)}</td>
                      <td className="num faint">{fixed(a.threshold)}</td>
                      <td className="mono">{a.dst_port}/{protocolName(a.protocol)}</td>
                      <td><Badge kind="st" value={a.review_status} /></td>
                      <td className="mono faint">{a.ground_truth ?? "–"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pager page={data.page} pageSize={data.page_size} total={data.total} onPage={(p) => update("page", String(p))} />
          </>
        )}
      </Panel>
    </>
  );
}
