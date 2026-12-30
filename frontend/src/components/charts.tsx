import { compact } from "../format";

// Small SVG charts. Each chart scales to its container width through the viewBox.

export interface Series {
  name: string;
  color: string;
  points: [number, number][];
  dashed?: boolean;
}

interface Axis {
  min: number;
  max: number;
  label: string;
  ticks?: number[];
  format?: (v: number) => string;
  log?: boolean;
}

const W = 420;
const H = 240;
const PAD = { left: 44, right: 12, top: 10, bottom: 34 };

function scale(axis: Axis, size: number, invert: boolean) {
  const lo = axis.log ? Math.log10(Math.max(axis.min, 1e-6)) : axis.min;
  const hi = axis.log ? Math.log10(axis.max) : axis.max;
  return (v: number) => {
    const x = axis.log ? Math.log10(Math.max(v, axis.min)) : v;
    const t = hi === lo ? 0 : (x - lo) / (hi - lo);
    return invert ? size * (1 - t) : size * t;
  };
}

export function LineChart({
  series,
  x,
  y,
  diagonal,
  markers,
  ariaLabel,
}: {
  series: Series[];
  x: Axis;
  y: Axis;
  diagonal?: boolean;
  markers?: { x: number; label: string }[];
  ariaLabel: string;
}) {
  const iw = W - PAD.left - PAD.right;
  const ih = H - PAD.top - PAD.bottom;
  const sx = scale(x, iw, false);
  const sy = scale(y, ih, true);
  const xt = x.ticks ?? [x.min, (x.min + x.max) / 2, x.max];
  const yt = y.ticks ?? [y.min, (y.min + y.max) / 2, y.max];
  const fx = x.format ?? ((v: number) => String(v));
  const fy = y.format ?? ((v: number) => String(v));
  return (
    <div>
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={ariaLabel} style={{ width: "100%" }}>
        <g transform={`translate(${PAD.left},${PAD.top})`}>
          {yt.map((t) => (
            <g key={`y${t}`}>
              <line x1={0} x2={iw} y1={sy(t)} y2={sy(t)} stroke="var(--border)" />
              <text x={-6} y={sy(t) + 3} textAnchor="end">
                {fy(t)}
              </text>
            </g>
          ))}
          {xt.map((t) => (
            <text key={`x${t}`} x={sx(t)} y={ih + 14} textAnchor="middle">
              {fx(t)}
            </text>
          ))}
          {diagonal && (
            <line x1={0} y1={ih} x2={iw} y2={0} stroke="var(--text-faint)" strokeDasharray="3 3" />
          )}
          {markers?.map((m) => (
            <g key={m.label}>
              <line x1={sx(m.x)} x2={sx(m.x)} y1={0} y2={ih} stroke="var(--text-muted)" strokeDasharray="2 3" />
              <text x={sx(m.x) + 3} y={10}>
                {m.label}
              </text>
            </g>
          ))}
          {series.map((s) => (
            <polyline
              key={s.name}
              fill="none"
              stroke={s.color}
              strokeWidth={1.6}
              strokeDasharray={s.dashed ? "4 3" : undefined}
              points={s.points.map(([px, py]) => `${sx(px).toFixed(1)},${sy(py).toFixed(1)}`).join(" ")}
            />
          ))}
          <text x={iw / 2} y={ih + 28} textAnchor="middle">
            {x.label}
          </text>
          <text transform={`translate(${-34},${ih / 2}) rotate(-90)`} textAnchor="middle">
            {y.label}
          </text>
        </g>
      </svg>
      <div className="legend">
        {series.map((s) => (
          <span key={s.name}>
            <i style={{ background: s.color }} />
            {s.name}
          </span>
        ))}
      </div>
    </div>
  );
}

export function HBars({
  rows,
  format = (v) => compact(v),
  color = "var(--accent)",
}: {
  rows: { label: string; value: number; color?: string; title?: string }[];
  format?: (v: number) => string;
  color?: string;
}) {
  const max = Math.max(...rows.map((r) => Math.abs(r.value)), 1e-12);
  return (
    <div>
      {rows.map((r) => (
        <div className="bar-row" key={r.label} title={r.title}>
          <span className="mono" style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
            {r.label}
          </span>
          <div className="bar-track">
            <div
              className="bar-fill"
              style={{ width: `${(Math.abs(r.value) / max) * 100}%`, background: r.color ?? color }}
            />
          </div>
          <span className="num">{format(r.value)}</span>
        </div>
      ))}
    </div>
  );
}

// Signed contributions: bars grow right for evidence toward "attack", left toward "benign".
export function DivergingBars({ rows }: { rows: { label: string; value: number; detail: string }[] }) {
  const max = Math.max(...rows.map((r) => Math.abs(r.value)), 1e-12);
  return (
    <div>
      {rows.map((r) => (
        <div key={r.label} style={{ display: "grid", gridTemplateColumns: "170px 1fr 1fr 64px", gap: 8, alignItems: "center", padding: "3px 0" }}>
          <span className="mono" title={r.detail} style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
            {r.label}
          </span>
          <div className="bar-track" style={{ display: "flex", justifyContent: "flex-end" }}>
            {r.value < 0 && <div className="bar-fill" style={{ width: `${(-r.value / max) * 100}%`, background: "var(--benign)" }} />}
          </div>
          <div className="bar-track">
            {r.value > 0 && <div className="bar-fill" style={{ width: `${(r.value / max) * 100}%`, background: "var(--high)" }} />}
          </div>
          <span className="num">{r.value > 0 ? "+" : ""}{r.value.toFixed(2)}</span>
        </div>
      ))}
    </div>
  );
}

export function Timeline({
  points,
  ariaLabel,
}: {
  points: { bucket: number; flows: number; alerts: number; uncertain: number }[];
  ariaLabel: string;
}) {
  const iw = W * 2 - PAD.left - PAD.right;
  const ih = 150;
  const max = Math.max(...points.map((p) => p.flows), 1);
  // Bucket sizes span several orders of magnitude (a DoS burst against quiet hours), so bar
  // height uses a log scale; alerts and uncertain flows fill their share of each bar linearly.
  const height = (v: number) => (Math.log10(1 + v) / Math.log10(1 + max)) * ih;
  const bw = Math.max(iw / Math.max(points.length, 1) - 1, 1);
  const first = points[0]?.bucket ?? 0;
  const last = points[points.length - 1]?.bucket ?? 0;
  const time = (b: number) => new Date(b * 1000).toISOString().slice(5, 16).replace("T", " ");
  return (
    <svg viewBox={`0 0 ${W * 2} ${ih + 36}`} role="img" aria-label={ariaLabel} style={{ width: "100%" }}>
      <g transform={`translate(${PAD.left},8)`}>
        {[1, 10, 100, 1000, 10000, 100000, 1000000].filter((t) => t <= max).map((t) => (
          <g key={t}>
            <line x1={0} x2={iw} y1={ih - height(t)} y2={ih - height(t)} stroke="var(--border)" />
            <text x={-6} y={ih - height(t) + 3} textAnchor="end">
              {compact(t)}
            </text>
          </g>
        ))}
        {points.map((p, i) => {
          const x = i * (bw + 1);
          const h = height(p.flows);
          const ha = p.flows ? (p.alerts / p.flows) * h : 0;
          const hu = p.flows ? (p.uncertain / p.flows) * h : 0;
          return (
            <g key={p.bucket}>
              <title>{`${time(p.bucket)}  flows ${p.flows}  alerts ${p.alerts}  uncertain ${p.uncertain}`}</title>
              <rect x={x} y={ih - h} width={bw} height={h} className="timeline-flows" />
              <rect x={x} y={ih - ha - hu} width={bw} height={hu} fill="var(--uncertain)" />
              <rect x={x} y={ih - ha} width={bw} height={ha} fill="var(--high)" />
            </g>
          );
        })}
        <text x={0} y={ih + 16}>{points.length ? time(first) : ""}</text>
        <text x={iw} y={ih + 16} textAnchor="end">{points.length ? time(last) : ""}</text>
      </g>
    </svg>
  );
}

export function Matrix({ labels, rows, title }: { labels: string[]; rows: number[][]; title: string }) {
  const max = Math.max(...rows.flat(), 1);
  return (
    <div className="table-wrap">
      <table aria-label={title}>
        <thead>
          <tr>
            <th>true \ predicted</th>
            {labels.map((l) => (
              <th key={l} className="num">{l}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={labels[i]}>
              <td className="mono">{labels[i]}</td>
              {row.map((v, j) => (
                <td
                  key={j}
                  className="num"
                  style={{ background: `color-mix(in srgb, var(--accent) ${(6 + 34 * (v / max)).toFixed(1)}%, transparent)` }}
                >
                  {v.toLocaleString()}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
