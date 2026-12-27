import { expect, type Page, test } from "@playwright/test";
import english from "../../locales/en.json" with { type: "json" };
import { unknownEngine } from "../src/test/seventh-engine";
import { archiveState, assertNoNativeArchiveWork, installArchiveApi, openArchives, selectArchive } from "./archives";

type Investigation = "held-parts" | "regression";

async function openInvestigation(page: Page, investigation: Investigation, withUnknownRow = false) {
  await installArchiveApi(page);
  await page.evaluate(async ({ investigation, unknown }) => {
    const path = "/src/lib/api.ts";
    const client = await ((await import(path)) as typeof import("../src/lib/api")).api();
    const resources = client.warehouseResources;
    client.warehouseResources = async (...args) => {
      const page = await resources(...args);
      const coordinator = page.resources[0]!;
      coordinator.engine = "clickhouse";
      coordinator.connection_alias = "coordinator";
      page.resources.push({
        ...coordinator,
        connection_alias: "worker-node",
        source_name: "member log",
        position: { ...coordinator.position, resource_id: "worker" },
        selector: { ...coordinator.selector, database: "1".repeat(64) },
      });
      if (unknown) page.resources.unshift({
        ...coordinator, engine: unknown, source_name: "unfamiliar member",
        position: { ...coordinator.position, resource_id: "unfamiliar" },
        selector: { ...coordinator.selector, database: "2".repeat(64) },
      });
      return page;
    };
    const read = client.warehouseWindow;
    client.warehouseWindow = async (...args) => {
      const report = await read(...args);
      const isWorker = args[1].resource.database === "1".repeat(64);
      const focus = {
        database: "orders-alpha",
        node: "node-a",
        query_id: "coordinator-query",
        started_us: 100n,
        ended_us: 900n,
      };
      const source = {
        source: "system.query_log.workers",
        state: "collected" as const,
        records: 1,
        complete_scope: true,
        error_code: null,
        stopped: null,
      };
      const observations: import("../src/gen/ClickHouseObservation").ClickHouseObservation[] = isWorker
        ? [
            {
              kind: "worker-execution",
              observation: {
                ...focus,
                node: "node-b",
                query_id: "worker-42",
                initial_query_id: focus.query_id,
                initial_started_us: focus.started_us,
                query_duration_ms: 1n,
                read_rows: 2n,
                read_bytes: 800n,
                memory_usage: 500n,
                exception_code: 0,
              },
            },
          ]
        : [
            {
              kind: "execution",
              observation: {
                focus,
                tables: investigation === "held-parts" ? ["orders-alpha.events"] : [],
                family: "12",
                outcome: investigation === "held-parts" ? "ExceptionWhileProcessing" : "QueryFinish",
                exception_code: investigation === "held-parts" ? 252 : 0,
                query_duration_ms: 1n,
                read_rows: 10n,
                read_bytes: 100n,
                written_rows: 0n,
                written_bytes: 0n,
                memory_usage: 500n,
                profile: {},
              },
            },
            investigation === "held-parts" ? {
              kind: "part-retention",
              observation: {
                node: focus.node, database: focus.database, table: "events", part_name: "all_20_20_0",
                bytes_on_disk: 3641596n, attempted_s: 1795341600, observed_us: 1795341606000000n,
                removal_state: "Part ownership is not unique",
              },
            } : {
              kind: "plan-comparison",
              observation: {
                family: "12",
                earlier: { ...focus, query_id: "earlier-coordinator", started_us: 10n, ended_us: 50n },
                recent: focus,
                earlier_shape: { fingerprint: "a".repeat(64), steps: 3, joins: 0, sorts: 0, aggregates: 1 },
                recent_shape: { fingerprint: "b".repeat(64), steps: 4, joins: 0, sorts: 1, aggregates: 1 },
              },
            },
            {
              kind: "query-sample",
              observation: {
                node: focus.node,
                database: focus.database,
                query_id: focus.query_id,
                sampled_us: 200n,
                memory_usage: 20n,
                peak_memory_usage: 40n,
                sort_spills: 0n,
                aggregation_spills: 0n,
              },
            },
          ];
      report.next = null;
      report.discovery_complete = true;
      report.telemetry = {
        resources: [],
        activity: [],
        deadlocks: [],
        wait_intervals: [],
        replication: [],
        recorded: [
          {
            engine: "clickhouse",
            original: report.published[0]!.context.capture,
            observed_from: report.request.window.from,
            observed_until: report.request.window.until,
            read_complete: true,
            sources: [source],
            facts: observations.map(data => ({ engine: "clickhouse", fact: { kind: "observation", data } })),
          },
        ],
      };
      return report;
    };
  }, { investigation, unknown: withUnknownRow ? unknownEngine : null });
  await openArchives(page);
  await selectArchive(page);
  await page
    .locator(".archives")
    .getByRole("button", { name: /^orders-alpha · sessions/ })
    .click();
  const archive = page.locator(".archives");
  await archive.getByLabel(english["ui.window.from"], { exact: true }).fill("2026-11-22T09:00");
  await archive.getByLabel(english["ui.window.until"], { exact: true }).fill("2026-11-22T11:00");
  await archive.getByRole("button", { name: english["ui.window.workload"], exact: true }).click();
  await archive.locator(".operational-card summary").filter({ hasText: "2026-11-22T09:00" }).click();
  return archive;
}

test("an archived coordinator opens recorded memory and searches only its selected worker member", async ({ page }) => {
  const archive = await openInvestigation(page, "held-parts");
  await expect(archive.getByRole("heading", { name: english["ui.clickhouse.execution_history"] })).toBeVisible();
  await expect(archive.getByRole("columnheader", { name: english["ui.clickhouse.sample_memory"] })).toBeVisible();
  await expect(archive.getByRole("row", { name: /all_20_20_0.*Part ownership is not unique/ })).toBeVisible();
  await archive.getByText(english["ui.clickhouse.distributed"], { exact: true }).click();
  const search = archive.getByRole("button", { name: english["ui.clickhouse.find_workers"] });
  await expect(search).toBeDisabled();
  await archive.getByLabel("worker-node", { exact: true }).check();
  await search.click();
  // The worker's query id is a copy chip: shortened on screen, whole in its name.
  await expect(archive.getByRole("button", { name: english["ui.common.copy_id_title"].replace("{id}", "worker-42"), exact: true })).toBeVisible();
  await assertNoNativeArchiveWork(page);
});


test("a distributed regression shows the recorded operator changes for its two coordinator requests", async ({ page }) => {
  const archive = await openInvestigation(page, "regression");
  await expect(archive.getByText(english["ui.clickhouse.plan_comparison.changed"])).toBeVisible();
  await expect(archive.getByRole("row", { name: /Earlier.*earlier-coordinator/ })).toBeVisible();
  await expect(archive.getByRole("row", { name: /Recent.*coordinator-query/ })).toBeVisible();
  await assertNoNativeArchiveWork(page);
});

test("an unknown archive member cannot hide a known window or receive a follow-up read", async ({ page }) => {
  const archive = await openInvestigation(page, "held-parts", true);
  await expect(archive.getByRole("heading", { name: english["ui.clickhouse.execution_history"] })).toBeVisible();
  await archive.getByText(english["ui.clickhouse.distributed"], { exact: true }).click();
  await expect(archive.getByLabel("worker-node", { exact: true })).toBeVisible();
  await expect(archive.getByLabel("unfamiliar member", { exact: true })).toHaveCount(0);
  const before = await archiveState(page);
  await archive.getByRole("button", { name: /^orders-alpha · unfamiliar member/ }).click();
  await expect(archive.getByRole("alert")).toHaveText(`This build of Culprit has no ${unknownEngine} support`);
  await expect(archive.getByRole("button", { name: /^orders-alpha · sessions/ }).first()).toBeVisible();
  await expect(archive.getByRole("button", { name: english["ui.window.workload"], exact: true })).toHaveCount(0);
  const after = await archiveState(page);
  expect([after.windows, after.incidents, after.artifacts]).toEqual([before.windows, before.incidents, before.artifacts]);
});
