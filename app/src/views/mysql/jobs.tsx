import type { JobsViewEvidence } from "../../components/Jobs";
import { NativeValue } from "../../components/NativeObservationFields";
import type { EngineFact } from "../../gen/EngineFact";
import type { JobEntry } from "../../gen/JobEntry";
import type { JobExecutionTime } from "../../gen/JobExecutionTime";
import type { ObservationBody } from "../../gen/ObservationBody";
import { SOURCE_IDS } from "../../lib/health-sources";
import { t } from "../../lib/i18n";
import type { JobsReader } from "../job-evidence";

type CapturedMysqlFact = Extract<EngineFact, { engine: "mysql" }>["fact"];
export type MysqlEvents = Extract<CapturedMysqlFact, { kind: "scheduled-events" }>["data"];

const MYSQL_EVENTS_SOURCE = SOURCE_IDS.MYSQL_SCHEDULED_EVENTS;
function mysqlEventsView(data: MysqlEvents): JobsViewEvidence {
  return {
    context: data.snapshot.context,
    read_complete: data.read_complete,
    sources: data.snapshot.sources,
    observations: data.snapshot.observations,
    fact: { engine: "mysql", fact: { kind: "scheduled-events", data } },
  };
}

export const jobs = Object.freeze<JobsReader>({
  fromFact: (fact: EngineFact) =>
    fact.engine === "mysql" && fact.fact.kind === "scheduled-events" ? mysqlEventsView(fact.fact.data) : null,
  header: (evidence: JobsViewEvidence) => {
    if (
      (evidence.fact.engine === "mysql" && evidence.fact.fact.kind === "scheduled-events")
    ) {
      return { source: MYSQL_EVENTS_SOURCE, scope: t("view.mysql_events.ui.scope"), title: t("view.mysql_events.title") };
    }
    return null;
  },
  matchesEntry: (entry: JobEntry, body: ObservationBody) =>
    entry.kind === "state"
    && body.kind === "engine"
    && body.data.engine === "mysql"
    && body.data.fact.kind === "mysql-scheduled-event"
    && entry.row.job_id === null,
  executionTime: (time: JobExecutionTime) => {
    if (time.kind === "event-local") {
      return <>
        <NativeValue label={t("view.mysql_events.field.last_started")} value={time.started_without_offset} />
        <NativeValue label={t("view.mysql_events.field.time_zone")} value={time.event_time_zone ?? t("view.mysql_events.unknown")} />
      </>;
    }
    return null;
  },
});
