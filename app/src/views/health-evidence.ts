import type { ReactNode } from "react";
import type { CleanupRead } from "../components/CleanupEvidence";
import type { Engine } from "../gen/Engine";
import type { ObservationBody } from "../gen/ObservationBody";
import type { Report } from "../gen/Report";
import type { RetentionSnapshot } from "../gen/RetentionSnapshot";
import type { Snapshot } from "../gen/Snapshot";
import type { HealthTabProps } from "../components/Health";
import type { HealthSection, RequestMemoryRead, SessionMemoryRead } from "../components/HealthEvidence";
import { adapterFor } from "../lib/engine-adapters";
import * as readers from "./health-readers";

export type InstanceHealthProps = Pick<HealthTabProps, "report" | "pressure"> & { hasResourceOriginals: boolean };

export type HealthReader = {
  waitHistoryReason?: (snapshot: Pick<Snapshot, "sources">) => string | undefined;
  hasOperationalHealth?: (report: Report) => boolean;
  hasInstanceResourceOriginals?: (snapshot: Snapshot) => boolean;
  hasHealthEvidence?: (report: Report) => boolean;
  hasHealthReadIssue?: (report: Report) => boolean;
  instanceHealth?: (props: InstanceHealthProps) => HealthSection;
  extractCleanupReads?: (snapshot: Pick<Snapshot, "observations">) => CleanupRead[];
  matchCleanupFact?: (body?: ObservationBody) => { detail: ReactNode } | null;
  extractRetention?: (snapshot: Pick<Snapshot, "observations">) => RetentionSnapshot | null;
  requestMemory?: (report: Report) => RequestMemoryRead | null;
  sessionMemory?: (report: Report) => SessionMemoryRead | null;
  hasTerminationHistory?: (snapshot: Pick<Snapshot, "server" | "observations" | "sources">) => boolean;
  resolveNodeHealthSummary?: (snapshot: Pick<Snapshot, "server" | "observations" | "sources">) => "available" | "unavailable" | null;
};

export function healthReader(engine: Engine | undefined) {
  return engine === undefined ? undefined : adapterFor(readers, engine);
}

export function hasNativeOperationalHealth(report: Report): boolean {
  return healthReader(report.snapshot.server?.engine)?.hasOperationalHealth?.(report) === true;
}

export function hasNativeInstanceResourceOriginals(snapshot: Snapshot): boolean {
  return healthReader(snapshot.server?.engine)?.hasInstanceResourceOriginals?.(snapshot) === true;
}

export function hasNativeHealthEvidence(report: Report): boolean {
  return healthReader(report.snapshot.server?.engine)?.hasHealthEvidence?.(report) === true;
}

export function hasNativeHealthReadIssue(report: Report): boolean {
  return healthReader(report.snapshot.server?.engine)?.hasHealthReadIssue?.(report) === true;
}

export function extractNativeCleanupReads(snapshot: Pick<Snapshot, "server" | "observations">): CleanupRead[] {
  return healthReader(snapshot.server?.engine)?.extractCleanupReads?.(snapshot) ?? [];
}

export function matchNativeCleanupFact(body?: ObservationBody): { detail: ReactNode } | null {
  return body?.kind === "engine" ? healthReader(body.data.engine)?.matchCleanupFact?.(body) ?? null : null;
}

export function extractNativeRetention(snapshot: Pick<Snapshot, "server" | "observations">): RetentionSnapshot | null {
  return healthReader(snapshot.server?.engine)?.extractRetention?.(snapshot) ?? null;
}

export function nativeRequestMemory(report: Report): RequestMemoryRead | null {
  return healthReader(report.snapshot.server?.engine)?.requestMemory?.(report) ?? null;
}

export function nativeSessionMemory(report: Report): SessionMemoryRead | null {
  return healthReader(report.snapshot.server?.engine)?.sessionMemory?.(report) ?? null;
}

export function hasNativeTerminationHistory(snapshot: Pick<Snapshot, "server" | "observations" | "sources">): boolean {
  return healthReader(snapshot.server?.engine)?.hasTerminationHistory?.(snapshot) ?? false;
}

export function resolveNativeNodeHealthSummary(snapshot: Pick<Snapshot, "server" | "observations" | "sources">): "available" | "unavailable" | null {
  return healthReader(snapshot.server?.engine)?.resolveNodeHealthSummary?.(snapshot) ?? null;
}
