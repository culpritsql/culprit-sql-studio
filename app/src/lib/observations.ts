import type { ActivityHistory } from "../gen/ActivityHistory";
import type { CleanupSnapshot } from "../gen/CleanupSnapshot";
import type { CompilerAdmissionSnapshot } from "../gen/CompilerAdmissionSnapshot";
import type { DatabasePropertiesRead } from "../gen/DatabasePropertiesRead";
import type { IndexUsageScope } from "../gen/IndexUsageScope";
import type { JobsSnapshot } from "../gen/JobsSnapshot";
import type { LoggedFailure } from "../gen/LoggedFailure";
import type { MaintenanceProgressSnapshot } from "../gen/MaintenanceProgressSnapshot";
import type { MemoryFailureSnapshot } from "../gen/MemoryFailureSnapshot";
import type { NativeFailureSnapshot } from "../gen/NativeFailureSnapshot";
import type { NodeResources } from "../gen/NodeResources";
import type { Observation } from "../gen/Observation";
import type { ObservationBody } from "../gen/ObservationBody";
import type { OperationalCounter } from "../gen/OperationalCounter";
import type { PageWaitSnapshot } from "../gen/PageWaitSnapshot";
import type { PostureSnapshot } from "../gen/PostureSnapshot";
import type { RecordedPerformanceCounters } from "../gen/RecordedPerformanceCounters";
import type { RecordedProviderAcquisition } from "../gen/RecordedProviderAcquisition";
import type { RecordedQueryHistoryRead } from "../gen/RecordedQueryHistoryRead";
import type { RecordedSourceAcquisition } from "../gen/RecordedSourceAcquisition";
import type { SequenceCapacity } from "../gen/SequenceCapacity";
import type { SessionMemorySnapshot } from "../gen/SessionMemorySnapshot";
import type { Snapshot } from "../gen/Snapshot";
import type { SpaceUsage } from "../gen/SpaceUsage";
import type { StatementCounterSnapshot } from "../gen/StatementCounterSnapshot";
import type { StorageRead } from "../gen/StorageRead";
import type { TaskSpaceSnapshot } from "../gen/TaskSpaceSnapshot";
import type { TerminationHistory } from "../gen/TerminationHistory";

type HasObservations = Pick<Snapshot, "observations">;

type BodyOfKind<K extends ObservationBody["kind"]> = {
  [V in ObservationBody as V["kind"]]: V["data"];
}[K];

function allOfKind<K extends ObservationBody["kind"]>(snapshot: HasObservations, kind: K): BodyOfKind<K>[] {
  const out: BodyOfKind<K>[] = [];
  for (const obs of snapshot.observations ?? []) {
    if (obs.body.kind === kind) {
      out.push((obs.body as Extract<ObservationBody, { kind: K }>).data as unknown as BodyOfKind<K>);
    }
  }
  return out;
}

function firstOfKind<K extends ObservationBody["kind"]>(snapshot: HasObservations, kind: K): BodyOfKind<K> | null {
  for (const obs of snapshot.observations ?? []) {
    if (obs.body.kind === kind) {
      return (obs.body as Extract<ObservationBody, { kind: K }>).data as unknown as BodyOfKind<K>;
    }
  }
  return null;
}

export const observationsOf = (snapshot: HasObservations): Observation[] => snapshot.observations ?? [];
export const spaces = (snapshot: HasObservations): SpaceUsage[] => allOfKind(snapshot, "space");
export const counters = (snapshot: HasObservations): OperationalCounter[] => allOfKind(snapshot, "counter");
export const sequences = (snapshot: HasObservations): SequenceCapacity[] => allOfKind(snapshot, "sequence");
export const logFailures = (snapshot: HasObservations): LoggedFailure[] => allOfKind(snapshot, "log-failure");
export const indexUsageScope = (snapshot: HasObservations): IndexUsageScope | null => firstOfKind(snapshot, "index-usage-scope");
export const activityHistory = (snapshot: HasObservations): ActivityHistory | null => firstOfKind(snapshot, "activity-history");
export const terminationHistory = (snapshot: HasObservations): TerminationHistory | null => firstOfKind(snapshot, "termination-history");
export const nodeResources = (snapshot: HasObservations): NodeResources | null => firstOfKind(snapshot, "node-resources");
export const memoryFailures = (snapshot: HasObservations): MemoryFailureSnapshot | null => firstOfKind(snapshot, "memory-failures");
export const nativeFailures = (snapshot: HasObservations): NativeFailureSnapshot | null => firstOfKind(snapshot, "native-failures");
export const jobs = (snapshot: HasObservations): JobsSnapshot | null => firstOfKind(snapshot, "jobs");
export const sessionMemory = (snapshot: HasObservations): SessionMemorySnapshot | null => firstOfKind(snapshot, "session-memory");
export const pageWaits = (snapshot: HasObservations): PageWaitSnapshot | null => firstOfKind(snapshot, "page-waits");
export const taskSpace = (snapshot: HasObservations): TaskSpaceSnapshot | null => firstOfKind(snapshot, "task-space");
export const compilerAdmission = (snapshot: HasObservations): CompilerAdmissionSnapshot | null => firstOfKind(snapshot, "compiler-admission");
export const maintenanceProgress = (snapshot: HasObservations): MaintenanceProgressSnapshot | null => firstOfKind(snapshot, "maintenance-progress");
export const cleanupReads = (snapshot: HasObservations): CleanupSnapshot[] => allOfKind(snapshot, "cleanup");
export const posture = (snapshot: HasObservations): PostureSnapshot | null => firstOfKind(snapshot, "posture");
export const sourceAcquisitions = (snapshot: HasObservations): RecordedSourceAcquisition[] => allOfKind(snapshot, "source-acquisition");
export const providerAcquisition = (snapshot: HasObservations): RecordedProviderAcquisition | null => firstOfKind(snapshot, "provider-acquisition");
export const storageRead = (snapshot: HasObservations): StorageRead | null => firstOfKind(snapshot, "storage");
export const databasePropertiesRead = (snapshot: HasObservations): DatabasePropertiesRead | null => firstOfKind(snapshot, "database-properties");
export const databasePerformanceCounters = (snapshot: HasObservations): RecordedPerformanceCounters | null => firstOfKind(snapshot, "database-performance-counters");
export const statementWork = (snapshot: HasObservations): StatementCounterSnapshot | null => firstOfKind(snapshot, "statement-work");
export const runtimeFragmentsRead = (snapshot: HasObservations): RecordedQueryHistoryRead | null => firstOfKind(snapshot, "runtime-fragments");
export const queryWaitFragmentsRead = (snapshot: HasObservations): RecordedQueryHistoryRead | null => firstOfKind(snapshot, "query-wait-fragments");
