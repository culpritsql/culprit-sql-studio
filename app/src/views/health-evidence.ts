import type { ReactNode } from "react";
import type { ActivityHistory } from "../gen/ActivityHistory";
import type { CleanupRead } from "../components/CleanupEvidence";
import type { Engine } from "../gen/Engine";
import type { ObservationBody } from "../gen/ObservationBody";
import type { Report } from "../gen/Report";
import type { SessionMemorySnapshot } from "../gen/SessionMemorySnapshot";
import type { Snapshot } from "../gen/Snapshot";
import { ENGINES } from "../lib/engines";
import type { HealthTabProps } from "../components/Health";
import type { HealthSection } from "../components/HealthEvidence";
import { adapterFor, firstAvailable } from "../lib/engine-adapters";
import * as readers from "./health-readers";

export type InstanceHealthProps = Pick<HealthTabProps, "report" | "pressure"> & { hasResourceOriginals: boolean };

export type HealthReader = {
  waitHistoryReason?: (snapshot: Pick<Snapshot, "sources">) => string | undefined;
  hasOperationalHealth?: (report: Report) => boolean;
  hasInstanceResourceOriginals?: (snapshot: Snapshot) => boolean;
  hasHealthEvidence?: (report: Report) => boolean;
  hasHealthReadIssue?: (report: Report) => boolean;
  configuredLogRateHealth?: (report: Report) => HealthSection;
  instanceHealth?: (props: InstanceHealthProps) => HealthSection;
  extractCleanupReads?: (snapshot: Pick<Snapshot, "observations">) => CleanupRead[];
  matchCleanupFact?: (body?: ObservationBody) => { detail: ReactNode } | null;
  extractActivityHistory?: (snapshot: Pick<Snapshot, "observations">) => ActivityHistory | null;
  extractSessionMemory?: (snapshot: Pick<Snapshot, "observations">) => SessionMemorySnapshot | null;
  hasTerminationHistory?: (snapshot: Pick<Snapshot, "server" | "observations" | "sources">) => boolean;
  resolveNodeHealthSummary?: (snapshot: Pick<Snapshot, "server" | "observations" | "sources">) => "available" | "unavailable" | null;
};

export function healthReader(engine: Engine | undefined) {
  return engine === undefined ? undefined : adapterFor(readers, engine);
}

export function hasNativeOperationalHealth(report: Report): boolean {
  return ENGINES.some((engine) => healthReader(engine)?.hasOperationalHealth?.(report) === true);
}

export function hasNativeInstanceResourceOriginals(snapshot: Snapshot): boolean {
  return ENGINES.some((engine) => healthReader(engine)?.hasInstanceResourceOriginals?.(snapshot) === true);
}

export function hasNativeHealthEvidence(report: Report): boolean {
  return ENGINES.some((engine) => healthReader(engine)?.hasHealthEvidence?.(report) === true);
}

export function hasNativeHealthReadIssue(report: Report): boolean {
  return ENGINES.some((engine) => healthReader(engine)?.hasHealthReadIssue?.(report) === true);
}

export function extractNativeCleanupReads(snapshot: Pick<Snapshot, "observations">): CleanupRead[] {
  return ENGINES.flatMap((engine) => healthReader(engine)?.extractCleanupReads?.(snapshot) ?? []);
}

export function matchNativeCleanupFact(body?: ObservationBody): { detail: ReactNode } | null {
  return body?.kind === "engine" ? healthReader(body.data.engine)?.matchCleanupFact?.(body) ?? null : null;
}

export function extractNativeActivityHistory(snapshot: Pick<Snapshot, "observations">): ActivityHistory | null {
  return firstAvailable(readers, (reader) => reader.extractActivityHistory?.(snapshot));
}

export function extractNativeSessionMemory(snapshot: Pick<Snapshot, "observations">): SessionMemorySnapshot | null {
  return firstAvailable(readers, (reader) => reader.extractSessionMemory?.(snapshot));
}

export function hasNativeTerminationHistory(snapshot: Pick<Snapshot, "server" | "observations" | "sources">): boolean {
  return healthReader(snapshot.server?.engine)?.hasTerminationHistory?.(snapshot) ?? false;
}

export function resolveNativeNodeHealthSummary(snapshot: Pick<Snapshot, "server" | "observations" | "sources">): "available" | "unavailable" | null {
  return healthReader(snapshot.server?.engine)?.resolveNodeHealthSummary?.(snapshot) ?? null;
}
