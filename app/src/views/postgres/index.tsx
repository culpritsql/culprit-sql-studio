import type { FreezeAge } from "../../gen/FreezeAge";
import type { JobEntry } from "../../gen/JobEntry";
import type { JobsSnapshot } from "../../gen/JobsSnapshot";
import type { OperationalFact } from "../../gen/OperationalFact";
import type { Report } from "../../gen/Report";
import type { Snapshot } from "../../gen/Snapshot";
import type { SourceOutcome } from "../../gen/SourceOutcome";
import { count } from "../../lib/format";
import { SOURCE_IDS } from "../../lib/health-sources";
import { t } from "../../lib/i18n";
import type { NativeEngineViews } from "../engine-registry";

export const TIMESCALE_JOB_SOURCES = [
  SOURCE_IDS.TIMESCALE_JOBS,
  SOURCE_IDS.TIMESCALE_JOB_RUNS,
  SOURCE_IDS.TIMESCALE_CONTINUOUS_AGGREGATES,
] as const;

export function postgresMultixacts(snapshot: Pick<Snapshot, "observations">): FreezeAge[] {
  const out: FreezeAge[] = [];
  for (const obs of snapshot.observations ?? []) {
    if (obs.body.kind === "engine" && obs.body.data.engine === "postgres" && obs.body.data.fact.kind === "multixact-freeze-age") {
      out.push(obs.body.data.fact.data);
    }
  }
  return out;
}

function PostgresOperationalHealthDetails({ report }: { report: Report }) {
  const raw = postgresMultixacts(report.snapshot);
  if (raw.length === 0) return null;
  const multixacts = [...raw].sort((a, b) => b.age - a.age).slice(0, 100);
  return <details>
    <summary>{t("ui.operational_health.multixacts", { count: String(raw.length) })}</summary>
    {raw.length > 100 && <p className="muted">{t("ui.operational_health.multixacts_first_100")}</p>}
    <div className="operational-grid">{multixacts.map((m) => <div className="operational-card" key={m.subject}>
      <h4>{m.subject}</h4>
      <p>{t("ui.operational_health.multixact_age", { age: count(m.age) })}</p>
      <p className="muted">{m.freeze_max_age !== null ? t("ui.operational_health.multixact_freeze", { max: count(m.freeze_max_age) }) : t("ui.operational_health.multixact_no_freeze")}</p>
    </div>)}</div>
  </details>;
}

export const postgresViews: NativeEngineViews = {
  hasOperationalHealth: (report: Report) => postgresMultixacts(report.snapshot).length > 0,
  OperationalHealthDetails: PostgresOperationalHealthDetails,
  jobSources: TIMESCALE_JOB_SOURCES,
  resolveJobsHeader: (evidence: JobsSnapshot | null, sources: SourceOutcome[]) => {
    if (evidence?.kind === "timescale") {
      return {
        source: TIMESCALE_JOB_SOURCES[0],
        scope: t("ui.jobs.scope"),
        title: t("view.jobs.title"),
        windowNote: t("ui.jobs.window", { from: evidence.snapshot.metadata.run_window.from, until: evidence.snapshot.metadata.run_window.until }),
      };
    }
    if (!evidence && sources.some((o) => TIMESCALE_JOB_SOURCES.some((s) => s === o.source))) {
      return { source: TIMESCALE_JOB_SOURCES[0], scope: t("ui.jobs.scope"), title: t("view.jobs.title") };
    }
    return null;
  },
  matchJobEntry: (entry: JobEntry, fact: OperationalFact) => {
    const shapeMatches = (entry.kind === "state" && fact.kind === "timescale-job-state")
      || (entry.kind === "retained-run" && fact.kind === "timescale-job-run")
      || (entry.kind === "continuous-aggregate" && fact.kind === "timescale-continuous-aggregate");
    if (!shapeMatches) return false;
    return "job_id" in fact.data ? fact.data.job_id === entry.job_id : entry.job_id === null;
  },
};
