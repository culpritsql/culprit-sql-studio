import type { EngineFact } from "../gen/EngineFact";
import type { Observation } from "../gen/Observation";
import type { SchedulerSnapshot } from "../gen/SchedulerSnapshot";

type SchedulerRead = SchedulerSnapshot<unknown, Observation>;

export type JobsViewEvidence = Pick<SchedulerRead, "context" | "sources" | "observations"> & {
  read_complete: boolean;
  fact: EngineFact;
};

export function schedulerEvidence(
  fact: EngineFact,
  { snapshot, read_complete }: { snapshot: SchedulerRead; read_complete: boolean },
): JobsViewEvidence {
  const { context, sources, observations } = snapshot;
  return { context, sources, observations, read_complete, fact };
}
