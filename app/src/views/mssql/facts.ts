import type { Report } from "../../gen/Report";
import { SOURCE_IDS } from "../../lib/health-sources";
import type { PublicSection } from "./SuspectPageHistory";
import type { CachedRuntimeRead } from "../../gen/CachedRuntimeRead";
import type { CapturedOperationalRead } from "../../gen/CapturedOperationalRead";
import type { CleanupSnapshot } from "../../gen/CleanupSnapshot";
import type { CompilationSnapshot } from "../../gen/CompilationSnapshot";
import type { CompilerAdmissionSnapshot } from "../../gen/CompilerAdmissionSnapshot";
import type { DatabasePropertiesRead } from "../../gen/DatabasePropertiesRead";
import type { MemoryFailureSnapshot } from "../../gen/MemoryFailureSnapshot";
import type { MssqlAgentJobsSnapshot } from "../../gen/MssqlAgentJobsSnapshot";
import type { MssqlExtendedEventsSnapshot } from "../../gen/MssqlExtendedEventsSnapshot";
import type { MssqlFact } from "../../gen/MssqlFact";
import type { MssqlIndexedViewCatalog } from "../../gen/MssqlIndexedViewCatalog";
import type { PageWaitSnapshot } from "../../gen/PageWaitSnapshot";
import type { RecordedChangeCaptureHistories } from "../../gen/RecordedChangeCaptureHistories";
import type { RecordedManagedInstanceResourceRead } from "../../gen/RecordedManagedInstanceResourceRead";
import type { RecordedOperationalRead } from "../../gen/RecordedOperationalRead";
import type { RecordedPerformanceCounters } from "../../gen/RecordedPerformanceCounters";
import type { RecordedPoolSettingsRead } from "../../gen/RecordedPoolSettingsRead";
import type { RecordedQueryHistoryRead } from "../../gen/RecordedQueryHistoryRead";
import type { Snapshot } from "../../gen/Snapshot";
import type { StorageRead } from "../../gen/StorageRead";
import type { TaskSpaceSnapshot } from "../../gen/TaskSpaceSnapshot";

type HasObservations = Pick<Snapshot, "observations">;
type MssqlPayloadFact = Extract<MssqlFact, { data: unknown }>;
type MssqlPayloadByKind = { [F in MssqlPayloadFact as F["kind"]]: F["data"] };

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
export const hyperscaleLogComponents = (snapshot: HasObservations): CapturedOperationalRead | null => firstMssqlOf(snapshot, "hyperscale-log-components");
export const numaNodes = (snapshot: HasObservations): RecordedOperationalRead[] => allMssqlOf(snapshot, "numa-nodes");
export const processCpuOriginals = (snapshot: HasObservations): RecordedOperationalRead[] => allMssqlOf(snapshot, "process-cpu-original");
export const poolSettings = (snapshot: HasObservations): RecordedPoolSettingsRead | null => firstMssqlOf(snapshot, "pool-settings");
export const changeCapture = (snapshot: HasObservations): RecordedChangeCaptureHistories =>
  firstMssqlOf(snapshot, "change-capture") ?? { cdc: [], change_feed: [] };
export const managedInstanceResources = (snapshot: HasObservations): RecordedManagedInstanceResourceRead | null =>
  firstMssqlOf(snapshot, "managed-instance-resources");
export const tempdbMetadataMemory = (snapshot: HasObservations): CapturedOperationalRead | null => firstMssqlOf(snapshot, "tempdb-metadata-memory");
export const memoryClerks = (snapshot: HasObservations): CapturedOperationalRead | null => firstMssqlOf(snapshot, "memory-clerks");
export const indexedViews = (snapshot: HasObservations): MssqlIndexedViewCatalog | null => firstMssqlOf(snapshot, "indexed-views");
export const memoryFailures = (snapshot: HasObservations): MemoryFailureSnapshot | null => firstMssqlOf(snapshot, "memory-failures");
export const pageWaits = (snapshot: HasObservations): PageWaitSnapshot | null => firstMssqlOf(snapshot, "page-waits");
export const taskSpace = (snapshot: HasObservations): TaskSpaceSnapshot | null => firstMssqlOf(snapshot, "task-space-read");
export const compilerAdmission = (snapshot: HasObservations): CompilerAdmissionSnapshot | null => firstMssqlOf(snapshot, "compiler-admission");
export const cleanupReads = (snapshot: HasObservations): CleanupSnapshot[] => allMssqlOf(snapshot, "cleanup");
export const storageRead = (snapshot: HasObservations): StorageRead | null => firstMssqlOf(snapshot, "storage");
export const databasePropertiesRead = (snapshot: HasObservations): DatabasePropertiesRead | null => firstMssqlOf(snapshot, "database-properties-read");
export const databasePerformanceCounters = (snapshot: HasObservations): RecordedPerformanceCounters | null => firstMssqlOf(snapshot, "database-performance-counters");
export const runtimeFragmentsRead = (snapshot: HasObservations): RecordedQueryHistoryRead | null => firstMssqlOf(snapshot, "runtime-fragments");
export const queryWaitFragmentsRead = (snapshot: HasObservations): RecordedQueryHistoryRead | null => firstMssqlOf(snapshot, "query-wait-fragments");
export const agentJobs = (snapshot: HasObservations): { snapshot: MssqlAgentJobsSnapshot; read_complete: boolean } | null => firstMssqlOf(snapshot, "agent-jobs");
export const extendedEvents = (snapshot: HasObservations): MssqlExtendedEventsSnapshot | null => firstMssqlOf(snapshot, "extended-events");

export function suspectPages(report: Report): PublicSection | undefined {
  const { sections } = report as Report & { sections?: PublicSection[] };
  return sections?.find(section => section.header.id === SOURCE_IDS.SUSPECT_PAGES);
}
