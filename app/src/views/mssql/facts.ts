import type { DatabasePropertiesRead } from "../../gen/DatabasePropertiesRead";
import type { EngineFact } from "../../gen/EngineFact";
import type { IndexStat } from "../../gen/IndexStat";
import type { MemoryFailureSnapshot } from "../../gen/MemoryFailureSnapshot";
import type { MssqlIndexedViewCatalog } from "../../gen/MssqlIndexedViewCatalog";
import type { RecordedRead } from "../../gen/RecordedRead";
import type { Snapshot } from "../../gen/Snapshot";
import type { TableStat } from "../../gen/TableStat";
import type { QueryStat } from "../../lib/report-workload";

type HasObservations = Pick<Snapshot, "observations">;
type MssqlFact = Extract<EngineFact, { engine: "mssql" }>["fact"];
type MssqlPayloadFact = Extract<MssqlFact, { data: unknown }>;
type MssqlPayloadByKind = { [F in MssqlPayloadFact as F["kind"]]: F["data"] };

export type CachedRuntimeRead = MssqlPayloadByKind["cached-runtime"];
type CapturedOperationalRead = MssqlPayloadByKind["section"]["read"];
export type RecordedOperationalRead = RecordedRead<CapturedOperationalRead>;
export type CleanupSnapshot = MssqlPayloadByKind["cleanup"];
export type CompilationSnapshot = MssqlPayloadByKind["query-compilation"];
export type CompilerAdmissionSnapshot = MssqlPayloadByKind["compiler-admission"];
type StorageRead = MssqlPayloadByKind["storage"];
export type PageWaitSnapshot = MssqlPayloadByKind["page-waits"];
export type PageWaitObservation = PageWaitSnapshot["observations"][number];
export type TaskSpaceSnapshot = MssqlPayloadByKind["task-space-read"];

export const tableFacts = (table: TableStat | undefined) => table?.native?.engine === "mssql" ? table.native.facts : undefined;
export const indexFacts = (index: IndexStat | undefined) => index?.native?.engine === "mssql" ? index.native.facts : undefined;
export const compileHistory = ({ costs }: QueryStat) => costs?.native?.engine === "mssql" ? costs.native.facts : undefined;

function* matchingMssqlData<K extends keyof MssqlPayloadByKind>(snapshot: HasObservations, kind: K): Generator<MssqlPayloadByKind[K]> {
  for (const { body } of snapshot.observations ?? []) {
    if (body.kind !== "engine" || body.data.engine !== "mssql") continue;
    const fact = body.data.fact;
    if ("data" in fact && fact.kind === kind) yield fact.data as MssqlPayloadByKind[K];
  }
}

function allMssqlOf<K extends keyof MssqlPayloadByKind>(snapshot: HasObservations, kind: K): MssqlPayloadByKind[K][] {
  return Array.from(matchingMssqlData(snapshot, kind));
}

function firstMssqlOf<K extends keyof MssqlPayloadByKind>(snapshot: HasObservations, kind: K): MssqlPayloadByKind[K] | null {
  for (const data of matchingMssqlData(snapshot, kind)) return data;
  return null;
}
export const queryCompilation = (snapshot: HasObservations): CompilationSnapshot | null => firstMssqlOf(snapshot, "query-compilation");
export const cachedRuntime = (snapshot: HasObservations): CachedRuntimeRead | null => firstMssqlOf(snapshot, "cached-runtime");
export const numaNodes = (snapshot: HasObservations): RecordedOperationalRead[] => allMssqlOf(snapshot, "numa-nodes");
export const processCpuOriginals = (snapshot: HasObservations): RecordedOperationalRead[] => allMssqlOf(snapshot, "process-cpu-original");
export const changeCapture = (snapshot: HasObservations): MssqlPayloadByKind["change-capture"] =>
  firstMssqlOf(snapshot, "change-capture") ?? { cdc: [], change_feed: [] };
export const managedInstanceResources = (snapshot: HasObservations): MssqlPayloadByKind["managed-instance-resources"] | null =>
  firstMssqlOf(snapshot, "managed-instance-resources");
export const indexedViews = (snapshot: HasObservations): MssqlIndexedViewCatalog | null => firstMssqlOf(snapshot, "indexed-views");
export const memoryFailures = (snapshot: HasObservations): MemoryFailureSnapshot | null => firstMssqlOf(snapshot, "memory-failures");
export const pageWaits = (snapshot: HasObservations): PageWaitSnapshot | null => firstMssqlOf(snapshot, "page-waits");
export const taskSpace = (snapshot: HasObservations): TaskSpaceSnapshot | null => firstMssqlOf(snapshot, "task-space-read");
export const requestMemory = (snapshot: HasObservations): MssqlPayloadByKind["request-memory"] | null => firstMssqlOf(snapshot, "request-memory");
export const instanceResources = (snapshot: HasObservations): MssqlPayloadByKind["instance-resources-read"] | null => firstMssqlOf(snapshot, "instance-resources-read");
export const compilerAdmission = (snapshot: HasObservations): CompilerAdmissionSnapshot | null => firstMssqlOf(snapshot, "compiler-admission");
export const statementGrants = (snapshot: HasObservations): MssqlPayloadByKind["statement-grants"][] => allMssqlOf(snapshot, "statement-grants");
export const cleanupReads = (snapshot: HasObservations): CleanupSnapshot[] => allMssqlOf(snapshot, "cleanup");
export const storageRead = (snapshot: HasObservations): StorageRead | null => firstMssqlOf(snapshot, "storage");
export const databasePropertiesRead = (snapshot: HasObservations): DatabasePropertiesRead | null => firstMssqlOf(snapshot, "database-properties-read");
