import type {
  ExportFile,
  ExportFormat,
  ExportOptions,
  Plan,
  PlanDiff,
  PublishedResourceRequest,
  PublishedResourceSelector,
  PublishedResources,
  WarehouseArtifactQuery,
  WarehouseArtifactReport,
  WarehouseConnectionInfo,
  WarehouseConnectionRef,
  WarehouseFleetReport,
  WarehouseFleetRequest,
  WarehouseIncidentView,
  WarehouseWindowComparison,
  WarehouseWindowComparisonQuery,
  WarehouseWindowQuery,
  WarehouseWindowReport,
} from "./types.js";
export type * from "./types.js";

export type ArchiveTransport = <T>(
  method: "GET" | "POST",
  path: string,
  body?: unknown,
  signal?: AbortSignal,
) => Promise<T>;

export interface ArchiveReader {
  warehouseConnections(
    signal?: AbortSignal,
  ): Promise<WarehouseConnectionInfo[]>;
  warehouseFleet(
    connection: WarehouseConnectionRef,
    request: WarehouseFleetRequest,
    signal?: AbortSignal,
  ): Promise<WarehouseFleetReport>;
  warehouseResources(
    connection: WarehouseConnectionRef,
    request: PublishedResourceRequest,
    signal?: AbortSignal,
  ): Promise<PublishedResources>;
  warehouseIncident(
    connection: WarehouseConnectionRef,
    resource: PublishedResourceSelector,
    around: string,
    signal?: AbortSignal,
  ): Promise<WarehouseIncidentView>;
  warehouseWindow(
    connection: WarehouseConnectionRef,
    request: WarehouseWindowQuery,
    signal?: AbortSignal,
  ): Promise<WarehouseWindowReport>;
  /** Which queries got slower from the baseline window to the recent one. The service reads both windows itself. */
  warehouseWindowComparison(
    connection: WarehouseConnectionRef,
    request: WarehouseWindowComparisonQuery,
    signal?: AbortSignal,
  ): Promise<WarehouseWindowComparison>;
  warehouseArtifacts(
    connection: WarehouseConnectionRef,
    request: WarehouseArtifactQuery,
    signal?: AbortSignal,
  ): Promise<WarehouseArtifactReport>;
}

export interface ArchivePlanClient {
  parsePlan(text: string, signal?: AbortSignal): Promise<Plan>;
  diffPlans(
    a: Plan,
    b: Plan,
    nameA: string,
    nameB: string,
    connection?: string | null,
    signal?: AbortSignal,
  ): Promise<PlanDiff>;
  exportPlan(
    plan: Plan,
    title: string,
    format: ExportFormat,
    options: ExportOptions,
    signal?: AbortSignal,
  ): Promise<ExportFile>;
  exportDiff(
    a: Plan,
    b: Plan,
    nameA: string,
    nameB: string,
    format: ExportFormat,
    options: ExportOptions,
    connection?: string | null,
    signal?: AbortSignal,
  ): Promise<ExportFile>;
}


export interface ArchiveHttpOptions {
  language?: () => string;
  httpError?: (status: number, body: unknown) => unknown;
  invalidResponse?: () => Error;
}

/** All archive reads return an object, except the connection directory which returns an array. */
export function createArchiveTransport(options: ArchiveHttpOptions = {}): ArchiveTransport {
  return async <T>(method: "GET" | "POST", path: string, body?: unknown, signal?: AbortSignal): Promise<T> => {
    signal?.throwIfAborted();
    const response = await fetch(path, {
      method,
      signal,
      credentials: "same-origin",
      headers: {
        ...(body !== undefined ? { "content-type": "application/json" } : {}),
        ...(options.language ? { "x-culprit-lang": options.language() } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    let payload: unknown;
    try {
      payload = await response.json();
    } catch (error) {
      signal?.throwIfAborted();
      if (error instanceof Error && error.name === "AbortError") throw error;
      // A failure can carry HTML or no body. A successful read must always carry JSON.
      if (response.ok) throw options.invalidResponse?.() ?? error;
    }
    signal?.throwIfAborted();
    if (!response.ok) {
      throw options.httpError?.(response.status, payload) ?? new Error(`HTTP ${response.status}`);
    }
    const directory = path === "/api/archive/connections";
    if (payload === null || typeof payload !== "object" || Array.isArray(payload) !== directory) {
      throw options.invalidResponse?.() ?? new TypeError("Invalid archive response");
    }
    return payload as T;
  };
}

const sameOrigin = createArchiveTransport();

export function createArchiveClient(
  send: ArchiveTransport = sameOrigin,
): ArchiveReader {
  return {
    warehouseConnections: (signal) =>
      send("GET", "/api/archive/connections", undefined, signal),
    warehouseFleet: (connection, request, signal) =>
      send("POST", "/api/archive/fleet", { connection, request }, signal),
    warehouseResources: (connection, request, signal) =>
      send("POST", "/api/archive/resources", { connection, request }, signal),
    warehouseIncident: (connection, resource, around, signal) =>
      send(
        "POST",
        "/api/archive/incident",
        { connection, resource, around },
        signal,
      ),
    warehouseWindow: (connection, request, signal) =>
      send("POST", "/api/archive/window", { connection, request }, signal),
    warehouseWindowComparison: (connection, request, signal) =>
      send("POST", "/api/archive/window-comparison", { connection, request }, signal),
    warehouseArtifacts: (connection, request, signal) =>
      send("POST", "/api/archive/artifacts", { connection, request }, signal),
  };
}

export function createArchivePlanClient(
  send: ArchiveTransport = sameOrigin,
): ArchivePlanClient {
  return {
    parsePlan: (text, signal) =>
      send("POST", "/api/plans/parse", { text }, signal),
    diffPlans: (a, b, nameA, nameB, _connection, signal) =>
      send(
        "POST",
        "/api/plans/diff",
        { a: { ...a, raw: null }, b: { ...b, raw: null }, nameA, nameB },
        signal,
      ),
    exportPlan: (plan, title, format, options, signal) =>
      send(
        "POST",
        "/api/plans/export-plan",
        {
          plan: format === "native" ? plan : { ...plan, raw: null },
          title,
          format,
          options,
        },
        signal,
      ),
    exportDiff: (a, b, nameA, nameB, format, options, _connection, signal) =>
      send(
        "POST",
        "/api/plans/export-diff",
        {
          a: { ...a, raw: null },
          b: { ...b, raw: null },
          nameA,
          nameB,
          format,
          options,
        },
        signal,
      ),
  };
}
