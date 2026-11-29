// Data access for the console. In "api" mode requests go to the SentinelAI server; in "static"
// mode the console reads a JSON snapshot written by `sentinelai export-static` and applies
// filters, sorting and paging in the browser.

export type Verdict = "model_alert" | "uncertain" | "benign";
export type Severity = "low" | "medium" | "high" | "critical";
export type ReviewStatus = "new" | "investigating" | "benign" | "confirmed" | "unresolved";

export interface Flow {
  flow_id: string;
  run_id: string;
  observed_at: string;
  dst_port: number;
  protocol: number;
  duration_us: number;
  fwd_packets: number;
  bwd_packets: number;
  fwd_bytes: number;
  bwd_bytes: number;
  score: number;
  verdict: Verdict;
  ground_truth: string | null;
  event_id?: string | null;
}

export interface AlertSummary {
  event_id: string;
  flow_id: string;
  observed_at: string;
  verdict: "model_alert" | "uncertain";
  score: number;
  threshold: number;
  predicted_category: string | null;
  category_confidence: number | null;
  severity: Severity;
  model_version: string;
  source: string;
  review_status: ReviewStatus;
  dst_port: number;
  protocol: number;
  ground_truth: string | null;
}

export interface Attribution {
  feature: string;
  value: number;
  contribution: number;
}

export interface Review {
  review_id: number;
  event_id: string;
  from_status: ReviewStatus;
  to_status: ReviewStatus;
  note: string;
  created_at: string;
}

export interface AlertDetail extends Omit<AlertSummary, "dst_port" | "protocol" | "ground_truth"> {
  raw_score: number;
  run_id: string;
  features: Record<string, number>;
  attributions: Attribution[] | null;
  flow: Flow;
  reviews: Review[];
  related_flows: { window_seconds: number; items: Flow[] };
  benign_reference: Record<string, { median: number; p95: number }> | null;
  thresholds: { alert: number; uncertain: number } | null;
}

export interface Page<T> {
  total: number;
  page: number;
  page_size: number;
  items: T[];
}

export interface ModelSummary {
  model_version: string;
  created_at: string;
  experiment_id: string | null;
  thresholds: { alert: number; uncertain: number };
  fpr_targets: { alert: number; uncertain: number } | null;
  categories: string[];
  features: number;
  dataset: { name?: string } | null;
}

export interface Run {
  run_id: string;
  source: string;
  dataset: string;
  model_version: string;
  started_at: string;
  status: string;
  flows: number;
  events: number;
  seconds: number | null;
}

export interface Overview {
  flows: { total: number; benign: number; uncertain: number; model_alert: number };
  alerts: {
    by_severity: Partial<Record<Severity, number>>;
    by_review_status: Partial<Record<ReviewStatus, number>>;
    by_category: Record<string, number>;
    open: number;
  };
  protocols: { protocol: number; flows: number; bytes: number }[];
  top_ports: { dst_port: number; protocol: number; flows: number; alerts: number }[];
  timeline: {
    bucket_seconds: number;
    points: { bucket: number; flows: number; alerts: number; uncertain: number; bytes: number }[];
  };
  ground_truth: { verdict: Verdict; truth_benign: number; n: number }[];
  observed_span: { first: string | null; last: string | null };
  runs: Run[];
  model: ModelSummary | null;
}

export interface Health {
  status: string;
  version: string;
  database_schema: number;
  model_loaded: boolean;
  model_version: string | null;
  flows: number;
  last_run: { run_id: string; status: string; finished_at: string | null } | null;
}

export interface ExperimentSummary {
  experiment_id: string;
  created_at: string;
  model_version: string | null;
  kind: string;
  dataset: string | null;
  pr_auc: number | null;
  recall: number | null;
  false_positive_rate: number | null;
}

export interface BinaryMetrics {
  threshold: number;
  support: { benign: number; attack: number };
  confusion: { tn: number; fp: number; fn: number; tp: number };
  precision: number;
  recall: number;
  f1: number;
  macro_f1: number;
  false_positive_rate: number;
  false_negative_rate: number;
  false_alerts_per_million_benign: number;
  balanced_accuracy: number;
  mcc: number;
  accuracy: number;
}

export interface TestResults {
  roc_auc: number;
  pr_auc: number;
  roc_curve: { fpr: number[]; tpr: number[] };
  pr_curve: { precision: number[]; recall: number[] };
  at_threshold: BinaryMetrics;
  per_category: { category: string; support: number; flagged_fraction: number }[];
  threshold_sweep: { threshold: number; recall: number; false_positive_rate: number; alerts: number }[];
}

export interface ReliabilityBin {
  bin_low: number;
  bin_high: number;
  mean_score: number;
  observed_rate: number;
  count: number;
}

export interface ModelResult {
  train_rows: number;
  train_seconds: number;
  test: TestResults;
  best_iteration?: number;
  test_raw_at_0_5?: BinaryMetrics;
  calibration?: {
    ece_raw: number;
    ece_calibrated: number;
    reliability_raw: ReliabilityBin[];
    reliability_calibrated: ReliabilityBin[];
  };
  inference?: { flows: number; seconds: number; microseconds_per_flow: number };
  feature_importance?: { feature: string; gain: number }[];
}

export interface LoadReport {
  source: string;
  rows_read: number;
  repeated_header_rows: number;
  unknown_label_rows: number;
  non_finite_rows: number;
  negative_rows: number;
  duplicate_rows: number;
  quarantined_rows?: number;
  rows_kept: number;
}

export interface Experiment {
  experiment_id: string;
  kind: string;
  created_at: string;
  model_version: string;
  dataset: {
    name: string;
    load_reports?: LoadReport[];
    manifest?: { source: string; retrieved: string; files: Record<string, string> };
    split?: Record<string, number>;
  };
  config: Record<string, unknown>;
  split: {
    method: string;
    holdout_date?: string | null;
    partitions: Record<string, { rows: number; categories: Record<string, number> }>;
  };
  features: { used: string[]; dropped_constant: string[] };
  thresholds: { alert: number; uncertain: number };
  detector: string;
  models: Record<string, ModelResult>;
  categorizer: {
    categories: string[];
    test_macro_f1?: number;
    test_confusion?: number[][];
    test_support?: number;
    test_unseen_categories?: string[];
  };
  resources: { total_seconds: number; peak_rss_mb: number };
  environment: {
    python: string;
    platform: string;
    cpu_count: number;
    threads: number;
    packages: Record<string, string>;
    git_commit: string | null;
  };
}

export interface StaticMeta {
  mode: "static";
  generated_at: string;
  flows_included: number;
  flows_total: number;
  flow_sampling: string;
  alerts_included: number;
  alerts_total: number;
  alert_sampling: string;
}

export interface NetworkInfo {
  supported: boolean;
  reason: string;
}

export const DATA_MODE: "api" | "static" =
  import.meta.env.VITE_DATA_MODE === "static" ? "static" : "api";

const STATIC_ROOT = `${import.meta.env.BASE_URL}data/`;

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

async function getJson<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, init);
  if (!response.ok) {
    let detail = response.statusText;
    try {
      const body = (await response.json()) as { detail?: unknown };
      if (typeof body.detail === "string") detail = body.detail;
    } catch {
      // Non-JSON error bodies keep the status text.
    }
    throw new ApiError(response.status, detail);
  }
  return (await response.json()) as T;
}

const cache = new Map<string, Promise<unknown>>();

function staticFile<T>(name: string): Promise<T> {
  let entry = cache.get(name);
  if (!entry) {
    entry = getJson<T>(`${STATIC_ROOT}${name}`);
    cache.set(name, entry);
  }
  return entry as Promise<T>;
}

function query(params: object): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== "") search.set(key, String(value));
  }
  const text = search.toString();
  return text ? `?${text}` : "";
}

export interface FlowQuery {
  verdict?: Verdict;
  protocol?: number;
  dst_port?: number;
  min_score?: number;
  sort?: "observed_at" | "score" | "duration_us" | "fwd_bytes";
  order?: "asc" | "desc";
  page?: number;
  page_size?: number;
}

export interface AlertQuery {
  severity?: Severity;
  status?: ReviewStatus;
  verdict?: "model_alert" | "uncertain";
  category?: string;
  sort?: "observed_at" | "score";
  order?: "asc" | "desc";
  page?: number;
  page_size?: number;
}

export function paginate<T>(items: T[], page = 1, pageSize = 50): Page<T> {
  const start = (page - 1) * pageSize;
  return { total: items.length, page, page_size: pageSize, items: items.slice(start, start + pageSize) };
}

function sortBy<T>(items: T[], key: keyof T, order: "asc" | "desc"): T[] {
  const sign = order === "asc" ? 1 : -1;
  return [...items].sort((a, b) => (a[key] < b[key] ? -sign : a[key] > b[key] ? sign : 0));
}

export const api = {
  health: (): Promise<Health> =>
    DATA_MODE === "static" ? staticFile("health.json") : getJson("/api/v1/health"),

  overview: (): Promise<Overview> =>
    DATA_MODE === "static" ? staticFile("overview.json") : getJson("/api/v1/overview"),

  meta: (): Promise<StaticMeta | null> =>
    DATA_MODE === "static" ? staticFile("meta.json") : Promise.resolve(null),

  network: (): Promise<NetworkInfo> =>
    DATA_MODE === "static" ? staticFile("network.json") : getJson("/api/v1/network"),

  async flows(q: FlowQuery): Promise<Page<Flow>> {
    if (DATA_MODE === "api") return getJson(`/api/v1/flows${query(q)}`);
    let items = await staticFile<Flow[]>("flows.json");
    items = items.filter(
      (f) =>
        (q.verdict === undefined || f.verdict === q.verdict) &&
        (q.protocol === undefined || f.protocol === q.protocol) &&
        (q.dst_port === undefined || f.dst_port === q.dst_port) &&
        (q.min_score === undefined || f.score >= q.min_score),
    );
    return paginate(sortBy(items, q.sort ?? "observed_at", q.order ?? "desc"), q.page, q.page_size);
  },

  async flow(id: string): Promise<Flow> {
    if (DATA_MODE === "api") return getJson(`/api/v1/flows/${encodeURIComponent(id)}`);
    const found = (await staticFile<Flow[]>("flows.json")).find((f) => f.flow_id === id);
    if (!found) throw new ApiError(404, "flow not in snapshot");
    const alert = (await staticFile<AlertSummary[]>("alerts.json")).find((a) => a.flow_id === id);
    return { ...found, event_id: alert?.event_id ?? null };
  },

  async alerts(q: AlertQuery): Promise<Page<AlertSummary>> {
    if (DATA_MODE === "api") return getJson(`/api/v1/alerts${query(q)}`);
    let items = await staticFile<AlertSummary[]>("alerts.json");
    items = items.filter(
      (a) =>
        (q.severity === undefined || a.severity === q.severity) &&
        (q.status === undefined || a.review_status === q.status) &&
        (q.verdict === undefined || a.verdict === q.verdict) &&
        (q.category === undefined || a.predicted_category === q.category),
    );
    return paginate(sortBy(items, q.sort ?? "observed_at", q.order ?? "desc"), q.page, q.page_size);
  },

  alert: (id: string): Promise<AlertDetail> =>
    DATA_MODE === "static"
      ? staticFile(`alerts/${encodeURIComponent(id)}.json`)
      : getJson(`/api/v1/alerts/${encodeURIComponent(id)}`),

  review(id: string, status: ReviewStatus, note: string): Promise<Review> {
    if (DATA_MODE === "static") {
      return Promise.reject(new ApiError(405, "reviews are disabled in the static snapshot"));
    }
    return getJson(`/api/v1/alerts/${encodeURIComponent(id)}`, {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ status, note }),
    });
  },

  experiments: (): Promise<ExperimentSummary[]> =>
    DATA_MODE === "static" ? staticFile("experiments.json") : getJson("/api/v1/experiments"),

  experiment: (id: string): Promise<Experiment> =>
    DATA_MODE === "static"
      ? staticFile(`experiments/${encodeURIComponent(id)}.json`)
      : getJson(`/api/v1/experiments/${encodeURIComponent(id)}`),
};
