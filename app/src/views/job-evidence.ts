import type { ReactNode } from "react";
import type { JobsHeaderPresentation, JobsViewEvidence } from "../components/Jobs";
import type { EngineFact } from "../gen/EngineFact";
import type { JobEntry } from "../gen/JobEntry";
import type { JobExecutionTime } from "../gen/JobExecutionTime";
import type { ObservationBody } from "../gen/ObservationBody";
import type { Snapshot } from "../gen/Snapshot";
import { adapterFor, admittedAdapters } from "../lib/engine-adapters";
import { type FactReader, firstNativeObservation } from "../lib/observations";
import * as readers from "./job-readers";

export type JobsReader = FactReader<JobsViewEvidence> & {
  header: (evidence: JobsViewEvidence) => JobsHeaderPresentation | null;
  matchesEntry: (entry: JobEntry, body: ObservationBody) => boolean;
  executionTime?: (time: JobExecutionTime) => ReactNode | null;
};

export function extractNativeJobs(snapshot: Pick<Snapshot, "observations">): JobsViewEvidence | null {
  return firstNativeObservation(snapshot, readers);
}

export function fromNativeJobsFact(fact: EngineFact): JobsViewEvidence | null {
  return adapterFor(readers, fact.engine)?.fromFact(fact) ?? null;
}

export function resolveNativeJobsHeader(evidence: JobsViewEvidence | null): JobsHeaderPresentation | null {
  return evidence ? adapterFor(readers, evidence.fact.engine)?.header(evidence) ?? null : null;
}

export function matchNativeJobEntry(entry: JobEntry, body: ObservationBody): boolean {
  return body.kind === "engine" && adapterFor(readers, body.data.engine)?.matchesEntry(entry, body) === true;
}

export function renderNativeJobExecutionTime(time: JobExecutionTime): ReactNode | null {
  for (const reader of admittedAdapters(readers)) {
    const rendered = reader.executionTime?.(time);
    if (rendered != null) return rendered;
  }
  return null;
}
