import { type JobsViewEvidence, schedulerEvidence } from "../../lib/scheduler";
import type { EngineFact } from "../../gen/EngineFact";
import type { JobEntry } from "../../gen/JobEntry";
import type { ObservationBody } from "../../gen/ObservationBody";
import { SOURCE_IDS } from "../../lib/health-sources";
import { t } from "../../lib/i18n";
import type { JobsReader } from "../job-evidence";

const TIMESCALE_JOB_SOURCES = [
  SOURCE_IDS.TIMESCALE_JOBS,
  SOURCE_IDS.TIMESCALE_JOB_RUNS,
  SOURCE_IDS.TIMESCALE_CONTINUOUS_AGGREGATES,
] as const;

export const jobs = Object.freeze<JobsReader>({
  fromFact: (fact: EngineFact) =>
    fact.engine === "postgres" && fact.fact.kind === "timescale-jobs" ? schedulerEvidence(fact, fact.fact.data) : null,
  header: (evidence: JobsViewEvidence) => {
    if (evidence.fact.engine === "postgres" && evidence.fact.fact.kind === "timescale-jobs") {
      const window = evidence.fact.fact.data.snapshot.metadata.run_window;
      return {
        source: TIMESCALE_JOB_SOURCES[0],
        scope: t("ui.jobs.scope"),
        title: t("view.jobs.title"),
        windowNote: t("ui.jobs.window", { from: window.from, until: window.until }),
      };
    }
    return null;
  },
  matchesEntry: (entry: JobEntry, body: ObservationBody) => {
    if (body.kind !== "engine" || body.data.engine !== "postgres") return false;
    const fact = body.data.fact;
    const shapeMatches = (entry.kind === "state" && fact.kind === "timescale-job-state")
      || (entry.kind === "retained-run" && fact.kind === "timescale-job-run")
      || (entry.kind === "continuous-aggregate" && fact.kind === "timescale-continuous-aggregate");
    if (!shapeMatches) return false;
    return "job_id" in fact.data ? fact.data.job_id === entry.row.job_id : entry.row.job_id === null;
  },
});
