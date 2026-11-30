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
import type { SuspectPageHistoryRead } from "../../gen/SuspectPageHistoryRead";
import type { TaskSpaceSnapshot } from "../../gen/TaskSpaceSnapshot";

type HasObservations = Pick<Snapshot, "observations">;
type MssqlFactOf<K extends MssqlFact["kind"]> = {
  [V in MssqlFact as V["kind"]]: V["data"];
}[K];

function allMssqlOf<K extends MssqlFact["kind"]>(snapshot: HasObservations, kind: K): MssqlFactOf<K>[] {
  const out: MssqlFactOf<K>[] = [];
  for (const obs of snapshot.observations ?? []) {
    if (obs.body.kind === "engine" && obs.body.data.engine === "mssql" && obs.body.data.fact.kind === kind) {
      out.push(obs.body.data.fact.data as unknown as MssqlFactOf<K>);
    }
  }
  return out;
}

function firstMssqlOf<K extends MssqlFact["kind"]>(snapshot: HasObservations, kind: K): MssqlFactOf<K> | null {
  for (const obs of snapshot.observations ?? []) {
    if (obs.body.kind === "engine" && obs.body.data.engine === "mssql" && obs.body.data.fact.kind === kind) {
      return obs.body.data.fact.data as unknown as MssqlFactOf<K>;
    }
  }
  return null;
}

export const queryCompilation = (snapshot: HasObservations): CompilationSnapshot | null => firstMssqlOf(snapshot, "query-compilation");
export const cachedRuntime = (snapshot: HasObservations): CachedRuntimeRead | null => firstMssqlOf(snapshot, "cached-runtime");
export const hyperscaleLogComponents = (snapshot: HasObservations): CapturedOperationalRead | null => firstMssqlOf(snapshot, "hyperscale-log-components");
export const suspectPages = (snapshot: HasObservations): SuspectPageHistoryRead | null => firstMssqlOf(snapshot, "suspect-pages");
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
