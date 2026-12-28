import { expect, test, type Page } from "@playwright/test";
import captured from "../../fixtures/clickhouse-demo.json" with { type: "json" };
import planSamples from "../../fixtures/plan-samples.json" with { type: "json" };
import type { ClickHouseObservation } from "../src/gen/ClickHouseObservation";
import type { Plan } from "../src/gen/Plan";
import type { Snapshot } from "../src/gen/Snapshot";
import { clickhouseObservations } from "../src/views/clickhouse/ClickHouseHealth";
import { fromRust } from "../src/test/fixtures";
import { openConnection, waitForReport } from "./demo";

async function showSnapshot(page: Page, snapshot: Snapshot, view: "dashboard" | "queries" = "dashboard") {
  await openConnection(page, "mssql-demo");
  await waitForReport(page);
  await page.evaluate(async ({ path, snapshot, view }) => {
    const store = await import(path) as typeof import("./report-store");
    const { active, connections, report } = store.getState();
    if (!active || report.status !== "ready") throw new Error("expected saved report");
    const displayed = {
      snapshot: { ...snapshot, connection: active }, sections: [], findings: [], locked: [], assessments: [],
      provenance: store.fixtureProvenance("clickhouse-health-fixture"),
      summary: { ...report.report.summary, opportunities: 0, table_ddls: [] },
    };
    const source = connections.find((row) => row.name === active);
    if (!source) throw new Error("expected displayed connection");
    await store.installHealthDashboard(source, report.report.snapshot.id, displayed.snapshot);
    const saved = connections.map((row) => row.name !== active ? row : {
      ...row, engine: snapshot.server.engine, preference_scope: "clickhouse-fixture", database: snapshot.server.database,
    });
    store.setState({
      view, active, connections: saved, report: { ...report, report: displayed },
      query: snapshot.workload?.queries[0]?.id ?? null,
    });
  }, { path: "/e2e/report-store.ts", snapshot, view });
}

test("a ClickHouse failure opens its native evidence and copies a selection for that exact execution", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await showSnapshot(page, fromRust<Snapshot>(captured));

  await page.locator('[data-tile="health"]').click();
  const card = page.locator(".operational-card").filter({ has: page.getByRole("heading", { name: "ClickHouse operations" }) });
  await card.locator("summary").filter({ hasText: "Collection details" }).click();
  await card.locator("summary").filter({ hasText: "system.query_log.exceptions" }).click();
  const original = clickhouseObservations(fromRust<Snapshot>(captured)).find(row => row.kind === "failure" && row.observation.exception_name === "TOO_MANY_PARTS");
  if (original?.kind !== "failure") throw new Error("missing failed insert");
  const summary = card.getByTitle(`TOO_MANY_PARTS · ${original.observation.query_id}`, { exact: true });
  await summary.click();
  const failed = summary.locator("..");
  await failed.getByRole("combobox").selectOption("events");
  await failed.getByRole("button", { name: "Copy collector selection" }).click();
  const selection = JSON.parse(await page.evaluate(() => navigator.clipboard.readText()));
  expect(selection.focus.request.query_id).toBe(original.observation.query_id);
  expect(selection.focus.request.started_us).toBe(original.observation.started_us);
  expect(selection.focus.target.incarnation).toBe(captured.identity.incarnation);
  expect(selection.focus.table).toBe("events");
});

test("resource ranking opens a successful execution from the saved scan", async ({ page }) => {
  const snapshot = structuredClone(captured);
  const query = snapshot.workload.queries[0]!;
  const resources = {
    bytes_read: 8000000, max_memory_bytes: 36612254, cpu_samples: query.executions, total_cpu_us: 26336,
    latency_samples: 1, p95_ms: 26, stddev_ms: 0, network_send_us: null, examples: [{focus:{node:"node-a",database:"orders",query_id:"successful-example",started_us:1735732800000000,ended_us:1735732800026000},
      family:query.id, outcome:"QueryFinish",exception_code:0,query_duration_ms:26,read_rows:1000000,read_bytes:8000000,
      written_rows:0,written_bytes:0,memory_usage:36612254,profile:{SelectedMarks:25}}],
  };
  Object.assign(query, { costs: { ...query.costs, native: { engine: "clickhouse", facts: resources } } });
  await showSnapshot(page, fromRust<Snapshot>(snapshot), "queries");
  await page.getByRole("button",{name:"Choose the measure column"}).click();
  await page.getByRole("menuitemradio",{name:"Largest execution memory"}).click();
  await page.getByText(/^Inspect execution ·/).click();
  await expect(page.getByText("successful-example",{exact:true})).toBeVisible();
  await expect(page.getByText("SelectedMarks",{exact:true})).toBeVisible();
});

test("Health changes units between node CPU and memory on the same minute timeline", async ({page}, info) => {
  const snapshot = fromRust<Snapshot>(captured);
  const rows = Array.from({length:4}, (_,i) => ({kind:"node-minute",observation:{
    node:"on-call-node", database:"orders", minute:1735732800 + i*60,
    quota_cpu_fraction:0.25 + i*0.15,host_cpu_fraction:null,resident_bytes:8000000 + i*2000000,
    cgroup_headroom_bytes:null,host_available_bytes:null,replica_queue:0,
  }}));
  snapshot.observations = fromRust<ClickHouseObservation[]>([...rows]).map((row) => ({ source: "clickhouse", scope: "database", body: { kind: "engine", data: { engine: "clickhouse", fact: { kind: "observation", data: row } } } }));
  await showSnapshot(page,snapshot);
  await page.locator('[data-tile="health"]').click();
  await expect(page.getByRole("heading",{name:"Shared node health · on-call-node"})).toBeVisible();
  const measure = page.getByRole("combobox",{name:"Measure"});
  await expect(measure).toHaveValue("quota_cpu_fraction");
  await page.getByRole("button", {name: /Server resident memory/}).click();
  await expect(measure).toHaveValue("resident_bytes");
  await expect(page.getByText("Peak 13.4 MB")).toBeVisible();
  await expect(page.getByLabel("Server resident memory",{exact:true}).last()).toBeVisible();
  await page.screenshot({animations:"disabled", path:info.outputPath("clickhouse-health.png")});
});

test("query details label the plan returned for each selected family", async ({ page }) => {
  const snapshot = fromRust<Snapshot>(captured);
  await showSnapshot(page, snapshot, "queries");
  const sample = fromRust<Plan>(planSamples.find(pair => pair.product === "clickhouse")!.plans[0]);
  await page.evaluate(async ({ path, sample }) => {
    const { api } = await import(path) as typeof import("../src/lib/api");
    const client = await api();
    const kinds = ["actual", "compiled", "estimated"] as const;
    const replies = new Map<string, Plan>();
    client.queryPlan = async (_name, id) => {
      if (!replies.has(id)) replies.set(id, { ...sample, kind: kinds[replies.size]! });
      return replies.get(id)!;
    };
  }, { path: "/src/lib/api.ts", sample });
  await page.getByRole("tab", { name: /^Plan/ }).click();
  const source = page.locator(".query-detail .pv-kind-label");
  await expect(source).toHaveText("Actual plan");
  const rows = page.locator("tr.row");
  await rows.nth(1).click();
  await expect(source).toHaveText("Compiled plan");
  await rows.nth(2).click();
  await expect(source).toHaveText("Estimated plan");
});

test("browsing query plans waits for the previous lookup and shows the final selection", async ({ page }) => {
  await showSnapshot(page, fromRust<Snapshot>(captured), "queries");
  await page.evaluate(async path => {
    const { api } = await import(path) as typeof import("../src/lib/api");
    const client = await api();
    let active = false;
    const calls: string[] = [];
    client.queryPlan = async (_name, id) => {
      if (active) throw new Error("overlapping plan reads");
      calls.push(id);
      active = true;
      if (calls.length === 1) await new Promise<void>(resolve => {
        window.addEventListener("release-first-plan", () => resolve(), { once: true });
      });
      active = false;
      throw { code: "permission_denied", message: id, hint: null };
    };
    Object.assign(window, { planReadCalls: calls });
  }, "/src/lib/api.ts");
  const calls = () => page.evaluate(() => (window as unknown as { planReadCalls: string[] }).planReadCalls);
  await page.getByRole("tab", { name: /^Plan/ }).click();
  await expect.poll(async () => (await calls()).length).toBe(1);
  const rows = page.locator("tr.row");
  await rows.nth(1).click();
  await rows.nth(2).click();
  await page.evaluate(() => window.dispatchEvent(new Event("release-first-plan")));
  await expect.poll(async () => (await calls()).length).toBe(2);
  const last = (await calls())[1]!;
  await expect(page.locator(".query-detail .notice")).toContainText(last);
  await expect(page.locator(".query-detail .qd-meta .id-chip")).toHaveAttribute("title", `${last} · click to copy`);
  await page.getByRole("button", { name: "Try again" }).click();
  await expect.poll(async () => (await calls()).length).toBe(3);
  expect((await calls())[2]).toBe(last);
});
