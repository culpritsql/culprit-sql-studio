import type { IndexUsageScope } from "../gen/IndexUsageScope";
import type { LoggedFailure } from "../gen/LoggedFailure";
import type { Observation } from "../gen/Observation";
import type { ObservationBody } from "../gen/ObservationBody";
import type { OperationalCounter } from "../gen/OperationalCounter";
import type { PostureSnapshot } from "../gen/PostureSnapshot";
import type { RecordedProviderAcquisition } from "../gen/RecordedProviderAcquisition";
import type { RecordedSourceAcquisition } from "../gen/RecordedSourceAcquisition";
import type { SequenceCapacity } from "../gen/SequenceCapacity";
import type { SessionMemorySnapshot } from "../gen/SessionMemorySnapshot";
import type { Snapshot } from "../gen/Snapshot";
import type { SpaceUsage } from "../gen/SpaceUsage";
import type { StatementCounterSnapshot } from "../gen/StatementCounterSnapshot";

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
export const sessionMemory = (snapshot: HasObservations): SessionMemorySnapshot | null => firstOfKind(snapshot, "session-memory-snapshot");
export const posture = (snapshot: HasObservations): PostureSnapshot | null => firstOfKind(snapshot, "posture");
export const sourceAcquisitions = (snapshot: HasObservations): RecordedSourceAcquisition[] => allOfKind(snapshot, "source-acquisition");
export const providerAcquisition = (snapshot: HasObservations): RecordedProviderAcquisition | null => firstOfKind(snapshot, "provider-acquisition");
export const statementWork = (snapshot: HasObservations): StatementCounterSnapshot | null => firstOfKind(snapshot, "statement-work");
