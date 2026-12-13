import { expect, test } from "bun:test";
import type { PublishedDatabaseResource } from "../gen/PublishedDatabaseResource";
import type { PublishedResources } from "../gen/PublishedResources";
import type { WarehouseFleetReport } from "../gen/WarehouseFleetReport";
import type { WarehouseIncidentView } from "../gen/WarehouseIncidentView";
import { partial } from "../test/fixtures";
import type { WarehousesApi } from "./api/warehouses";
import { browseRequest, EMPTY_RANGE, investigate, nextBrowsePage, publicationTarget, readBrowse } from "./archive-reads";
import { t } from "./i18n";

const range = { from: "2026-11-22T10:00", until: "2026-11-22T12:00" };
const connection = { name: "orders", revision: "a" };
const selector = { namespace_id: "n", database: "db" };

test("archive bounds require both endpoints in order and continuations retain the exact acquisition cutoff", () => {
  for (const mode of ["publications", "fleet"] as const) {
    expect(browseRequest(mode, { from: range.from, until: "" })).toBeNull();
    expect(browseRequest(mode, { from: range.until, until: range.from })).toBeNull();
    expect(browseRequest(mode, EMPTY_RANGE)?.request.window).toBeNull();
    const first = browseRequest(mode, range)!;
    expect(first.request.window).toEqual({ from: "2026-11-22T10:00:00.000Z", until: "2026-11-22T12:00:00.000Z" });
    if (first.mode === "fleet") {
      const fleet = partial<WarehouseFleetReport>({ request: first.request, next: { selection_key: "f", resource_id: "r" } });
      expect(nextBrowsePage({ mode: "fleet", fleet })?.request).toEqual({ ...first.request, after: fleet.next });
    } else {
      const page = partial<PublishedResources>({
        as_of: first.request.as_of, window: first.request.window, next: { selection_key: "p", position: { resource_id: "r" } },
      });
      expect(nextBrowsePage({ mode: "publications", page })?.request).toEqual({ ...first.request, after: page.next });
    }
  }
});

test("a publication preserves the collector's clock for incidents and native bounds for window search", () => {
  const row = partial<PublishedDatabaseResource>({
    position: { resource_id: "source" }, database_name: "orders", selector,
    collected_from: "2026-11-22T12:00:00Z", collected_until: "2026-11-22T12:01:00Z",
    native_time: { kind: "utc", from: "2026-11-22T09:00:00Z", until: "2026-11-22T09:05:00Z" },
  });
  const selected = publicationTarget(row);
  expect(selected.selector).toBe(selector);
  expect(selected.around).toBe("2026-11-22T12:01");
  expect(selected.anchorUntil).toBe(row.native_time.kind === "utc" ? row.native_time.until : "");
  expect(selected.range.until).toBe("2026-11-22T09:06");
});

test("wrong cutoffs, oversized publication pages and unrelated incidents cannot replace the selection", async () => {
  const selection = browseRequest("publications", range)!;
  const signal = new AbortController().signal;
  const response = partial<PublishedResources>({ as_of: "another cutoff", window: selection.request.window, resources: [] });
  const load = async () => partial<WarehousesApi>({
    warehouseResources: async () => response,
    warehouseIncident: async () => partial<WarehouseIncidentView>({ report: { database: "other" } }),
  });
  const source = { load, connection };
  await expect(readBrowse(source, selection, signal)).rejects.toThrow(t("ui.archives.changed"));
  response.as_of = selection.request.as_of;
  response.resources = Array.from({ length: selection.request.page_rows + 1 }, () => partial<PublishedDatabaseResource>({}));
  await expect(readBrowse(source, selection, signal)).rejects.toThrow(t("ui.archives.changed"));
  response.resources = [];
  await expect(readBrowse(source, selection, signal)).resolves.toEqual({ mode: "publications", page: response });
  await expect(investigate(source, selector, { kind: "incident", at: response.as_of }, signal))
    .rejects.toThrow(t("ui.archives.changed"));
});

test("retiring a request while the client loads prevents a late archive dispatch", async () => {
  const controller = new AbortController();
  const client = Promise.withResolvers<WarehousesApi>();
  const load = () => client.promise;
  const response = readBrowse({ load, connection }, browseRequest("publications", EMPTY_RANGE)!, controller.signal);
  controller.abort();
  let invoked = false;
  client.resolve(partial<WarehousesApi>({ warehouseResources: async () => { invoked = true; throw new Error("late"); } }));
  await expect(response).rejects.toMatchObject({ name: "AbortError" });
  expect(invoked).toBe(false);
});
