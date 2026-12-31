import { render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { type AlertDetail, type Health, type Overview as OverviewData, paginate } from "../api";
import { App } from "../App";
import { Alerts } from "../pages/Alerts";
import { Investigation } from "../pages/Investigation";
import { Overview } from "../pages/Overview";
import { System } from "../pages/System";

// Fixtures follow the API response shapes. Values are illustrative test data.
const overview: OverviewData = {
  flows: { total: 1000, benign: 900, uncertain: 30, model_alert: 70 },
  alerts: {
    by_severity: { high: 50, medium: 20 },
    by_review_status: { new: 95, investigating: 5 },
    by_category: { dos: 50, brute_force: 20 },
    open: 70,
  },
  protocols: [{ protocol: 6, flows: 950, bytes: 10_000 }],
  top_ports: [{ dst_port: 80, protocol: 6, flows: 400, alerts: 50 }],
  timeline: { bucket_seconds: 600, points: [{ bucket: 1518598800, flows: 1000, alerts: 70, uncertain: 30, bytes: 10_000 }] },
  ground_truth: [
    { verdict: "model_alert", truth_benign: 1, n: 4 },
    { verdict: "model_alert", truth_benign: 0, n: 66 },
    { verdict: "benign", truth_benign: 0, n: 2 },
  ],
  observed_span: { first: "2018-02-14 09:00:00", last: "2018-02-14 11:00:00" },
  runs: [{ run_id: "r1", source: "test", dataset: "fixture", model_version: "m1", started_at: "2026-11-29T10:00:00", status: "completed", flows: 1000, events: 100, seconds: 2 }],
  model: { model_version: "m1", created_at: "2026-11-29", experiment_id: null, thresholds: { alert: 0.8, uncertain: 0.4 }, fpr_targets: null, categories: ["dos"], features: 70, dataset: null },
};

const alert: AlertDetail = {
  event_id: "e1",
  flow_id: "f1",
  run_id: "r1",
  observed_at: "2018-02-14 10:00:00",
  verdict: "model_alert",
  score: 0.93,
  raw_score: 0.97,
  threshold: 0.8,
  predicted_category: "dos",
  category_confidence: 0.9,
  severity: "high",
  model_version: "m1",
  source: "test",
  review_status: "new",
  features: { flow_pkts_s: 400 },
  attributions: [
    { feature: "flow_pkts_s", value: 400, contribution: 2.5 },
    { feature: "init_fwd_win_byts", value: -1, contribution: -0.4 },
  ],
  flow: { flow_id: "f1", run_id: "r1", observed_at: "2018-02-14 10:00:00", dst_port: 80, protocol: 6, duration_us: 1000, fwd_packets: 3, bwd_packets: 1, fwd_bytes: 120, bwd_bytes: 0, score: 0.93, verdict: "model_alert", ground_truth: "DoS attacks-Hulk" },
  reviews: [],
  related_flows: { window_seconds: 60, items: [] },
  benign_reference: { flow_pkts_s: { median: 12, p95: 90 } },
  thresholds: { alert: 0.8, uncertain: 0.4 },
};

const health: Health = {
  status: "ok",
  version: "0.1.0",
  database_schema: 1,
  model_loaded: true,
  model_version: "m1",
  flows: 1000,
  last_run: null,
};

const DATASET_URL = "https://registry.opendata.aws/cse-cic-ids2018";

function mockFetch(routes: Record<string, unknown>) {
  const fn = vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    const key = Object.keys(routes).find((k) => url.startsWith(k));
    if (!key) return new Response(JSON.stringify({ detail: "not found" }), { status: 404 });
    return new Response(JSON.stringify(routes[key]), { status: 200 });
  });
  vi.stubGlobal("fetch", fn);
  return fn;
}

afterEach(() => vi.unstubAllGlobals());

describe("Overview", () => {
  it("shows an empty state instead of numbers when nothing was processed", async () => {
    mockFetch({ "/api/v1/overview": { ...overview, flows: { total: 0, benign: 0, uncertain: 0, model_alert: 0 } } });
    render(<MemoryRouter><Overview /></MemoryRouter>);
    expect(await screen.findByText(/No flows have been processed/)).toBeInTheDocument();
  });

  it("renders counts from the API response", async () => {
    mockFetch({ "/api/v1/overview": overview });
    render(<MemoryRouter><Overview /></MemoryRouter>);
    await screen.findByText("Flows processed");
    const kpi = screen.getAllByText("Model alerts").map((n) => n.closest(".kpi")).find(Boolean) as HTMLElement;
    expect(within(kpi).getByText("70")).toBeInTheDocument();
    const fp = screen.getByText("Alerts on benign-labelled flows").closest(".kpi") as HTMLElement;
    expect(within(fp).getByText("4")).toBeInTheDocument();
    expect(screen.getByText("500/s")).toBeInTheDocument();
  });

  it.each([
    [0.019047619047619053, "alert ≥ 0.019"],
    [0.00042, "alert ≥ 4.2e-4"],
  ])("shows the alert threshold %s without rounding it to zero", async (alertAt, text) => {
    const model = { ...overview.model!, thresholds: { alert: alertAt, uncertain: 0 } };
    mockFetch({ "/api/v1/overview": { ...overview, model } });
    render(<MemoryRouter><Overview /></MemoryRouter>);
    expect(await screen.findByText(text)).toBeInTheDocument();
  });
});

describe("Alerts", () => {
  it("passes filters from the URL to the API", async () => {
    const fetch = mockFetch({
      "/api/v1/alerts": paginate([], 1, 50),
      "/api/v1/overview": overview,
    });
    render(
      <MemoryRouter initialEntries={["/alerts?severity=high&status=new"]}>
        <Routes><Route path="/alerts" element={<Alerts />} /></Routes>
      </MemoryRouter>,
    );
    expect(await screen.findByText(/No detection events match/)).toBeInTheDocument();
    const urls = fetch.mock.calls.map((c) => String(c[0]));
    expect(urls.some((u) => u.includes("severity=high") && u.includes("status=new"))).toBe(true);
  });
});

describe("Investigation", () => {
  it("shows model output, attributions with benign reference and allowed transitions", async () => {
    mockFetch({ "/api/v1/alerts/e1": alert });
    render(
      <MemoryRouter initialEntries={["/alerts/e1"]}>
        <Routes><Route path="/alerts/:id" element={<Investigation />} /></Routes>
      </MemoryRouter>,
    );
    expect(await screen.findByText("0.9300")).toBeInTheDocument();
    expect(screen.getAllByText("flow_pkts_s").length).toBeGreaterThan(0);
    expect(screen.getByText("90")).toBeInTheDocument();
    for (const s of ["investigating", "benign", "confirmed", "unresolved"]) {
      expect(screen.getByRole("button", { name: `Mark ${s}` })).toBeEnabled();
    }
    expect(screen.queryByRole("button", { name: "Mark new" })).toBeNull();
  });

  it("states plainly when no attribution data exists", async () => {
    mockFetch({ "/api/v1/alerts/e1": { ...alert, attributions: null } });
    render(
      <MemoryRouter initialEntries={["/alerts/e1"]}>
        <Routes><Route path="/alerts/:id" element={<Investigation />} /></Routes>
      </MemoryRouter>,
    );
    await waitFor(() => expect(screen.getByText(/No attribution data was stored/)).toBeInTheDocument());
  });
});

describe("paginate", () => {
  it("returns the requested slice and the full total", () => {
    const page = paginate([1, 2, 3, 4, 5], 2, 2);
    expect(page.items).toEqual([3, 4]);
    expect(page.total).toBe(5);
  });
});

describe("System", () => {
  it("cites the dataset and links to its AWS listing", async () => {
    mockFetch({ "/api/v1/health": health });
    render(<MemoryRouter><System /></MemoryRouter>);
    const panel = (await screen.findByRole("heading", { name: "Dataset" })).closest(".panel") as HTMLElement;
    expect(within(panel).getByRole("link", { name: DATASET_URL })).toHaveAttribute("href", DATASET_URL);
    expect(within(panel).getByText(/accessed on 29 November 2026/)).toBeInTheDocument();
    expect(within(panel).getByText(/ICISSP 2018/)).toBeInTheDocument();
  });
});

describe("Layout", () => {
  it("cites the dataset in the footer of every page", async () => {
    mockFetch({ "/api/v1/overview": overview });
    const { container } = render(<App />);
    const footer = container.querySelector(".foot") as HTMLElement;
    expect(within(footer).getByRole("link", { name: DATASET_URL })).toHaveAttribute("href", DATASET_URL);
    expect(within(footer).getByText(/datasets keep their own terms/)).toBeInTheDocument();
    await screen.findByText("Flows processed");
  });

  it("moves focus to the main region from the skip link without changing the route", async () => {
    mockFetch({ "/api/v1/overview": overview });
    render(<App />);
    const before = window.location.hash;
    screen.getByRole("link", { name: "Skip to content" }).click();
    expect(document.activeElement).toBe(screen.getByRole("main"));
    expect(window.location.hash).toBe(before);
    await screen.findByText("Flows processed");
  });
});
