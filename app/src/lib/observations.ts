import type { EngineFact } from "../gen/EngineFact";
import type { IndexUsageScope } from "../gen/IndexUsageScope";
import type { LoggedFailure } from "../gen/LoggedFailure";
import type { Observation } from "../gen/Observation";
import type { ObservationBody } from "../gen/ObservationBody";
import type { OperationalCounter } from "../gen/OperationalCounter";
import type { PostureSnapshot } from "../gen/PostureSnapshot";
import type { RecordedProviderAcquisition } from "../gen/RecordedProviderAcquisition";
import type { RecordedSourceAcquisition } from "../gen/RecordedSourceAcquisition";
import type { SequenceCapacity } from "../gen/SequenceCapacity";
import type { Snapshot } from "../gen/Snapshot";
import type { SpaceUsage } from "../gen/SpaceUsage";
import type { StatementCounterSnapshot } from "../gen/StatementCounterSnapshot";
import { adapterFor, type EngineAdapters } from "./engine-adapters";
import { ENGINES } from "./engines";

type HasObservations = Pick<Snapshot, "observations">;

export type FactReader<T> = { fromFact: (fact: EngineFact) => T | null };

/** Retain roster order across sources and observation order within a single source. */
export function firstNativeObservation<T>(snapshot: HasObservations, readers: EngineAdapters<FactReader<T>>): T | null {
  for (const engine of ENGINES) {
    const reader = adapterFor(readers, engine);
    if (!reader) continue;
    for (const { body } of snapshot.observations ?? []) {
      if (body.kind !== "engine" || body.data.engine !== engine) continue;
      const evidence = reader.fromFact(body.data);
      if (evidence !== null) return evidence;
    }
  }
  return null;
}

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
export const posture = (snapshot: HasObservations): PostureSnapshot | null => firstOfKind(snapshot, "posture");
export const sourceAcquisitions = (snapshot: HasObservations): RecordedSourceAcquisition[] => allOfKind(snapshot, "source-acquisition");
export const providerAcquisition = (snapshot: HasObservations): RecordedProviderAcquisition | null => firstOfKind(snapshot, "provider-acquisition");
export const statementWork = (snapshot: HasObservations): StatementCounterSnapshot | null => firstOfKind(snapshot, "statement-work");
