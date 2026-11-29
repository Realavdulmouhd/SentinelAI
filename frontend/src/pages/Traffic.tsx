import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";

import { api, type Flow, type FlowQuery, type Verdict } from "../api";
import { Badge, Failure, Loading, Pager, Panel, useAsync } from "../components/ui";
import { bytes, count, duration, fixed, protocolName } from "../format";

const PAGE_SIZE = 50;
type SortKey = NonNullable<FlowQuery["sort"]>;

function numberParam(value: string | null): number | undefined {
  if (value === null || value === "") return undefined;
  const n = Number(value);
  return Number.isFinite(n) ? n : undefined;
}

export function Traffic() {
  const [params, setParams] = useSearchParams();
  const [selected, setSelected] = useState<Flow | null>(null);
  const q: FlowQuery = {
    verdict: (params.get("verdict") as Verdict | null) ?? undefined,
    protocol: numberParam(params.get("protocol")),
    dst_port: numberParam(params.get("dst_port")),
    min_score: numberParam(params.get("min_score")),
    sort: (params.get("sort") as SortKey | null) ?? "observed_at",
    order: params.get("order") === "asc" ? "asc" : "desc",
    page: numberParam(params.get("page")) ?? 1,
    page_size: PAGE_SIZE,
  };
  const { data, error, loading } = useAsync(() => api.flows(q), [params.toString()]);

  const update = (changes: Record<string, string | undefined>) => {
    const next = new URLSearchParams(params);
    for (const [k, v] of Object.entries(changes)) {
      if (v === undefined || v === "") next.delete(k);
      else next.set(k, v);
    }
    if (!("page" in changes)) next.delete("page");
    setParams(next);
  };
  const sortHeader = (key: SortKey, text: string, numeric = false) => (
    <th
      className={`sortable ${numeric ? "num" : ""}`}
      onClick={() => update({ sort: key, order: q.sort === key && q.order === "desc" ? "asc" : "desc" })}
    >
      {text} {q.sort === key ? (q.order === "desc" ? "▾" : "▴") : ""}
    </th>
  );

  return (
    <>
      <Panel title="Flow filters">
        <div className="filters">
          <label className="field">
            Verdict
            <select value={q.verdict ?? ""} onChange={(e) => update({ verdict: e.target.value })}>
              <option value="">any</option>
              <option value="model_alert">model alert</option>
              <option value="uncertain">uncertain</option>
              <option value="benign">benign</option>
            </select>
          </label>
          <label className="field">
            Protocol
            <select value={q.protocol ?? ""} onChange={(e) => update({ protocol: e.target.value })}>
              <option value="">any</option>
              <option value="6">TCP</option>
              <option value="17">UDP</option>
              <option value="0">0</option>
            </select>
          </label>
          <label className="field">
            Destination port
            <input
              type="number"
              min={0}
              max={65535}
              defaultValue={q.dst_port ?? ""}
              onKeyDown={(e) => e.key === "Enter" && update({ dst_port: e.currentTarget.value })}
              onBlur={(e) => update({ dst_port: e.currentTarget.value })}
            />
          </label>
          <label className="field">
            Minimum score
            <input
              type="number"
              min={0}
              max={1}
              step={0.05}
              defaultValue={q.min_score ?? ""}
              onBlur={(e) => update({ min_score: e.currentTarget.value })}
            />
          </label>
          <button onClick={() => setParams(new URLSearchParams())}>Clear</button>
        </div>
        <p className="note">
          The source schema carries destination port and protocol but no endpoint addresses, so flows
          are identified by service and time.
        </p>
      </Panel>

      <div className={selected ? "grid grid-main" : "grid"}>
        <Panel title="Flows" aside={data ? `${count(data.total)} matching` : undefined}>
          {error && <Failure error={error} />}
          {loading && !data && <Loading />}
          {data && (
            <>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      {sortHeader("observed_at", "Observed")}
                      <th>Flow</th>
                      <th>Service</th>
                      {sortHeader("duration_us", "Duration", true)}
                      <th className="num">Pkts fwd/bwd</th>
                      {sortHeader("fwd_bytes", "Bytes fwd", true)}
                      <th className="num">Bytes bwd</th>
                      {sortHeader("score", "Score", true)}
                      <th>Verdict</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.items.map((f) => (
                      <tr
                        key={f.flow_id}
                        className={`clickable ${selected?.flow_id === f.flow_id ? "selected" : ""}`}
                        onClick={() => setSelected(f)}
                      >
                        <td className="mono">{f.observed_at}</td>
                        <td className="mono faint">{f.flow_id}</td>
                        <td className="mono">
                          {f.dst_port}/{protocolName(f.protocol)}
                        </td>
                        <td className="num">{duration(f.duration_us)}</td>
                        <td className="num">
                          {count(f.fwd_packets)} / {count(f.bwd_packets)}
                        </td>
                        <td className="num">{bytes(f.fwd_bytes)}</td>
                        <td className="num">{bytes(f.bwd_bytes)}</td>
                        <td className="num">{fixed(f.score)}</td>
                        <td>
                          <Badge kind="v" value={f.verdict} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <Pager page={data.page} pageSize={data.page_size} total={data.total} onPage={(p) => update({ page: String(p) })} />
            </>
          )}
        </Panel>
        {selected && <FlowDetail flow={selected} onClose={() => setSelected(null)} />}
      </div>
    </>
  );
}

function FlowDetail({ flow, onClose }: { flow: Flow; onClose: () => void }) {
  const { data } = useAsync(() => api.flow(flow.flow_id), [flow.flow_id]);
  return (
    <Panel title="Flow detail" aside={<button onClick={onClose}>Close</button>}>
      <dl className="kv">
        <dt>Flow ID</dt>
        <dd>{flow.flow_id}</dd>
        <dt>Observed</dt>
        <dd>{flow.observed_at}</dd>
        <dt>Service</dt>
        <dd>
          {flow.dst_port}/{protocolName(flow.protocol)}
        </dd>
        <dt>Duration</dt>
        <dd>{duration(flow.duration_us)}</dd>
        <dt>Forward</dt>
        <dd>
          {count(flow.fwd_packets)} pkts · {bytes(flow.fwd_bytes)}
        </dd>
        <dt>Backward</dt>
        <dd>
          {count(flow.bwd_packets)} pkts · {bytes(flow.bwd_bytes)}
        </dd>
        <dt>Calibrated score</dt>
        <dd>{fixed(flow.score, 4)}</dd>
        <dt>Verdict</dt>
        <dd>
          <Badge kind="v" value={flow.verdict} />
        </dd>
        <dt>Dataset label</dt>
        <dd>{flow.ground_truth ?? "unlabelled"}</dd>
        <dt>Run</dt>
        <dd>{flow.run_id}</dd>
      </dl>
      {data?.event_id && (
        <p>
          <Link to={`/alerts/${data.event_id}`}>Open detection event →</Link>
        </p>
      )}
    </Panel>
  );
}
