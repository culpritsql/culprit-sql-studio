import type { PublishedDatabaseResource } from "../gen/PublishedDatabaseResource";
import type { PublishedResourceRequest } from "../gen/PublishedResourceRequest";
import type { PublishedResources } from "../gen/PublishedResources";
import type { PublishedResourceSelector } from "../gen/PublishedResourceSelector";
import type { PublishedResourceWindow } from "../gen/PublishedResourceWindow";
import type { WarehouseConnectionRef } from "../gen/WarehouseConnectionRef";
import type { WarehouseFleetReport } from "../gen/WarehouseFleetReport";
import type { WarehouseFleetRequest } from "../gen/WarehouseFleetRequest";
import type { WarehouseFleetRow } from "../gen/WarehouseFleetRow";
import type { WarehouseWindowComparisonQuery } from "../gen/WarehouseWindowComparisonQuery";
import type { WarehouseWindowQuery } from "../gen/WarehouseWindowQuery";
import type { WarehouseWindowReport } from "../gen/WarehouseWindowReport";
import type { ArchiveReader } from "../../../packages/culprit-archive-client/src/index";
import type { WarehousesApi } from "./api/warehouses";
import { type ArtifactSelection, artifactRequest, matchesArtifactRequest } from "./archive-artifacts";
import { matchesFleetRequest } from "./archive-fleet";
import { archiveSearchWindowInputs, archiveTimeInput, archiveUtcInput } from "./archive-time";
import { matchesComparisonRequest, matchesWindowRequest, nextWindowPage } from "./archive-window";
import { compareArchivedFindings } from "./archive-window-compare";
import { t } from "./i18n";

export type ArchiveLoader = (signal?: AbortSignal) => Promise<ArchiveReader>;
export type ArchiveManagerLoader = (signal?: AbortSignal) => Promise<WarehousesApi>;
export type RangeInputs = { from: string; until: string };
export const EMPTY_RANGE: RangeInputs = { from: "", until: "" };

const RESOURCE_PAGE_ROWS = 32;
const FLEET_PAGE_ROWS = 24;
const DEFAULT_FLEET_MAX_AGE_SECONDS = 1800;
/** A comparison reads at most 32 published analyses of a window. Beyond that it says that it's partial. */
const COMPARED_PAGE_ROWS = 8;
const COMPARED_PAGES = 4;

export type BrowseMode = "fleet" | "publications";
export type BrowseRequest =
  | { mode: "fleet"; request: WarehouseFleetRequest }
  | { mode: "publications"; request: PublishedResourceRequest };
export type BrowsePage =
  | { mode: "fleet"; fleet: WarehouseFleetReport }
  | { mode: "publications"; page: PublishedResources };

export type ArchiveSource = { load: ArchiveLoader; connection: WarehouseConnectionRef };

export function archiveBounds(range: RangeInputs) {
  const from = archiveUtcInput(range.from);
  const until = archiveUtcInput(range.until);
  return from && until && from < until ? { from, until } : null;
}

/** Fix both acquisition bounds and the cutoff before dispatch. Invalid bounds never issue a read. */
export function browseRequest(mode: BrowseMode, range: RangeInputs): BrowseRequest | null {
  const window = archiveBounds(range);
  if (!window && (range.from || range.until)) return null;
  const as_of = new Date().toISOString();
  if (mode === "publications") {
    return { mode, request: { as_of, window, page_rows: RESOURCE_PAGE_ROWS, after: null } };
  }
  return {
    mode,
    request: {
      as_of, window,
      max_age_seconds: DEFAULT_FLEET_MAX_AGE_SECONDS,
      filter: { environment: null, engine: null, attention_only: false, shared_group: null },
      sort: "attention", page_rows: FLEET_PAGE_ROWS, after: null,
    },
  };
}

/** A continuation keeps its original cutoff, filter and service-issued cursor. */
export function nextBrowsePage(result: BrowsePage): BrowseRequest | null {
  if (result.mode === "fleet") {
    const { request, next } = result.fleet;
    return next && { mode: "fleet", request: { ...request, after: next } };
  }
  const { as_of, window, next } = result.page;
  return next && { mode: "publications", request: { as_of, window, page_rows: RESOURCE_PAGE_ROWS, after: next } };
}

function matchesPage(page: PublishedResources, request: PublishedResourceRequest): boolean {
  const { window, after } = request;
  const bounds = window && page.window
    ? page.window.from === window.from && page.window.until === window.until
    : page.window === window;
  return page.as_of === request.as_of && bounds && page.resources.length <= request.page_rows
    && (!page.next || !after || page.next.selection_key === after.selection_key);
}

function verified<T>(response: T, matches: boolean): T {
  if (!matches) throw new Error(t("ui.archives.changed"));
  return response;
}

export async function readBrowse({ load, connection }: ArchiveSource, selection: BrowseRequest, signal: AbortSignal): Promise<BrowsePage> {
  const client = await load(signal);
  signal.throwIfAborted();
  if (selection.mode === "fleet") {
    const fleet = await client.warehouseFleet(connection, selection.request, signal);
    return { mode: "fleet", fleet: verified(fleet, matchesFleetRequest(fleet, selection.request)) };
  }
  const page = await client.warehouseResources(connection, selection.request, signal);
  return { mode: "publications", page: verified(page, matchesPage(page, selection.request)) };
}

export type ArchiveTarget = {
  engine: string;
  resourceId: string;
  selector: PublishedResourceSelector;
  databaseName: string;
  anchorUntil: string;
  around: string;
  range: RangeInputs;
  rawResource: PublishedDatabaseResource | null;
};

export function fleetTarget(row: WarehouseFleetRow): ArchiveTarget {
  const from = row.latest_observed_from ?? row.latest_collected_from;
  const until = row.latest_observed_until ?? row.latest_collected_until;
  return {
    engine: row.engine, resourceId: row.resource_id, selector: row.selector, databaseName: row.database_name,
    anchorUntil: until, around: archiveTimeInput(until), range: archiveSearchWindowInputs(from, until) ?? EMPTY_RANGE,
    rawResource: null,
  };
}

export function publicationTarget(row: PublishedDatabaseResource): ArchiveTarget {
  const from = row.native_time.kind === "utc" ? row.native_time.from : row.collected_from;
  const until = row.native_time.kind === "utc" ? row.native_time.until : row.collected_until;
  return {
    engine: row.engine, resourceId: row.position.resource_id, selector: row.selector, databaseName: row.database_name,
    anchorUntil: until, around: archiveTimeInput(row.collected_until), range: archiveSearchWindowInputs(from, until) ?? EMPTY_RANGE,
    rawResource: row,
  };
}

export async function readWindow({ load, connection }: ArchiveSource, request: WarehouseWindowQuery, signal: AbortSignal) {
  const client = await load(signal);
  signal.throwIfAborted();
  const report = await client.warehouseWindow(connection, request, signal);
  return verified(report, matchesWindowRequest(report, request));
}

export async function readWindowComparison({ load, connection }: ArchiveSource, request: WarehouseWindowComparisonQuery, signal: AbortSignal) {
  const client = await load(signal);
  signal.throwIfAborted();
  const comparison = await client.warehouseWindowComparison(connection, request, signal);
  return verified(comparison, matchesComparisonRequest(comparison, request));
}

/** What was found in only one of the two windows, from every published page of both. */
export async function readFindingsComparison(source: ArchiveSource, { baseline, recent, ...shared }: WarehouseWindowComparisonQuery, signal: AbortSignal) {
  const pagesOf = async (window: PublishedResourceWindow) => {
    const pages: WarehouseWindowReport[] = [];
    let request: WarehouseWindowQuery | null = { ...shared, window, view: "published-answers", page_rows: COMPARED_PAGE_ROWS, after: null };
    while (request && pages.length < COMPARED_PAGES) {
      const page: WarehouseWindowReport = await readWindow(source, request, signal);
      pages.push(page);
      request = nextWindowPage(page);
    }
    return pages;
  };
  return compareArchivedFindings(await pagesOf(baseline), await pagesOf(recent));
}

export type Investigation = { kind: "incident"; at: string } | { kind: "window"; query: WarehouseWindowQuery };

export async function investigate(source: ArchiveSource, selector: PublishedResourceSelector, request: Investigation, signal: AbortSignal) {
  if (request.kind === "window") return { kind: request.kind, window: await readWindow(source, request.query, signal) };
  const client = await source.load(signal);
  signal.throwIfAborted();
  const value = await client.warehouseIncident(source.connection, selector, request.at, signal);
  return { kind: request.kind, incident: verified(value, value.report.database === selector.database) };
}

export async function readArtifacts({ load, connection }: ArchiveSource, selector: PublishedResourceSelector,
  selection: ArtifactSelection, first: number, signal: AbortSignal) {
  const request = artifactRequest(selector, selection, first);
  const client = await load(signal);
  signal.throwIfAborted();
  const result = await client.warehouseArtifacts(connection, request, signal);
  return verified(result, matchesArtifactRequest(result, request));
}
