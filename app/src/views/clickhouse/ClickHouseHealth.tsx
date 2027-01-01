import { ChevronRight, Database } from "lucide-react";
import { useState } from "react";
import { ClickHouseQueryWork, CollectorSelection, ExecutionDetails } from "./ClickHouseExecutions";
import { ClickHouseTimeline } from "./ClickHouseTimeline";
import "./clickhouse-health.css";
import type { ClickHouseObservation } from "../../gen/ClickHouseObservation";
import type { DatabaseIdentity } from "../../gen/DatabaseIdentity";
import type { Snapshot } from "../../gen/Snapshot";
import type { SourceOutcome } from "../../gen/SourceOutcome";
import { count, when } from "../../lib/format";
import { t } from "../../lib/i18n";
import { CLICKHOUSE_OBSERVATION_SOURCES, DISK_SPACE_OBSERVATION, QUERY_FAMILY_OBSERVATION } from "./observation-sources";
import { Pager, usePage } from "../../components/ui/Pager";
import { queryRef } from "./query-ref";

const sources = CLICKHOUSE_OBSERVATION_SOURCES satisfies Record<ClickHouseObservation["kind"], string>;


export function clickhouseObservations(snapshot: Pick<Snapshot, "observations">): ClickHouseObservation[] {
  const out: ClickHouseObservation[] = [];
  for (const obs of snapshot.observations ?? []) {
    if (obs.body.kind === "engine" && obs.body.data.engine === "clickhouse" && obs.body.data.fact.kind === "observation") {
      out.push(obs.body.data.fact.data);
    }
  }
  return out;
}

/** The query id as recorded, for a tooltip that keeps it whole. */
const wholeId = (id: string) => id;

/** A record's name; `id` writes its query ids (`queryRef` on screen, `wholeId` in the tooltip). */
function recordLabel(point: ClickHouseObservation, id: (queryId: string) => string): string {
  switch (point.kind) {
    case "node-minute": case "activity-minute": return `${point.observation.node} · ${when(new Date(Number(point.observation.minute) * 1000).toISOString()).short}`;
    case "worker-pool-window": return point.observation.node;
    case "node-pressure": return point.observation.node;
    case "plan-comparison": return point.observation.family;
    case "part-retention": return point.observation.part_name;
    case DISK_SPACE_OBSERVATION: return point.observation.disk;
    case "failure": return `${point.observation.exception_name} · ${id(point.observation.query_id)}`;
    case "worker-execution": case "query-sample": return id(point.observation.query_id);
    case "execution-pressure": return `${point.observation.event} · ${id(point.observation.request.query_id)}`;
    case "distributed-regression": return point.observation.family;
    case "node-statement": case "running-statement": case "sending-stop": return point.observation.sample.state === "available" ? point.observation.sample.text : point.observation.family;
    case "view-event": return point.observation.view_name;
    case "execution": return id(point.observation.focus.query_id);
    case QUERY_FAMILY_OBSERVATION: return point.observation.sample.state === "available" ? point.observation.sample.text : point.observation.family;
    default: return `${point.observation.database}.${point.observation.table}`;
  }
}

/** Field names are native evidence identifiers. Values remain text even when supplied by a database client. */
function fieldValue(value: unknown): string {
  if (Array.isArray(value)) return value.map(fieldValue).join(", ");
  if (typeof value === "object" && value !== null) {
    return Object.entries(value).map(([key, item]) => `${key} = ${fieldValue(item)}`).join("\n");
  }
  return value == null ? "—" : String(value);
}

export function SourceRecords({ rows, target }: { rows: ClickHouseObservation[]; target: DatabaseIdentity | null }) {
  const { first, shown, pager } = usePage(rows);
  return <>
    {shown.map((point, index) =>
      <details key={first + index}>
        <summary title={recordLabel(point, wholeId)}><span className="ch-record-label">{recordLabel(point, queryRef)}</span></summary>
        {point.kind === QUERY_FAMILY_OBSERVATION && point.observation.sample.state === "available" && <pre>{point.observation.sample.text}</pre>}
        {point.kind === QUERY_FAMILY_OBSERVATION && point.observation.resources ? <ClickHouseQueryWork resources={point.observation.resources} executions={Number(point.observation.executions)} target={target} /> :
        point.kind === "execution" ? <ExecutionDetails execution={point.observation} target={target} /> : <dl className="obs-fields">
          {Object.entries(point.observation).map(([name, value]) => <div key={name}>
            <dt><code>{name}</code></dt><dd style={{ overflowWrap: "anywhere", whiteSpace: "pre-wrap" }}>{fieldValue(value)}</dd>
          </div>)}
        </dl>}
        {point.kind === "execution-pressure" && <CollectorSelection request={point.observation.request} target={target} />}
        {point.kind === "failure" && <CollectorSelection request={point.observation} tables={point.observation.tables} target={target} />}
      </details>)}
    <Pager {...pager} />
  </>;
}

function SourceCoverage({ outcomes, rows, target }: {
  outcomes: SourceOutcome[]; rows: ClickHouseObservation[]; target: DatabaseIdentity | null;
}) {
  const [open, setOpen] = useState(false);
  if (!outcomes.length) return null;
  const incomplete = outcomes.filter(outcome => outcome.state === "partial" || outcome.state === "unavailable");
  return <details className="ch-coverage" onToggle={e => setOpen(e.currentTarget.open)}>
    <summary><Database size={16} aria-hidden /><strong>{t("ui.clickhouse.collection_details")}</strong>
      <span className={incomplete.length ? "ch-incomplete" : "ch-source-count"}>
        {incomplete.length ? t("ui.clickhouse.incomplete_count", { n: incomplete.length }) : t("ui.clickhouse.sources_count", { n: outcomes.length })}
      </span><ChevronRight className="ch-disclosure" size={15} aria-hidden />
    </summary>
    {open && <div className="ch-source-list"><p className="muted">{t("provider.clickhouse.health_scope")}</p>{outcomes.map(outcome => {
      const group = rows.filter(row => sources[row.kind] === outcome.source);
      return <details key={outcome.source} className="ch-source">
        <summary><code>{outcome.source}</code><span>{t(`ui.replication.source.${outcome.state.replaceAll("-", "_")}`)} · {count(group.length)}</span></summary>
        {outcome.reason && <p className="muted">{outcome.reason.text}</p>}
        <SourceRecords rows={group} target={target} />
      </details>;
    })}</div>}
  </details>;
}

export function ClickHouseHealth({ snapshot }: { snapshot: Snapshot }) {
  const rows = clickhouseObservations(snapshot);
  const outcomes = (snapshot.sources ?? []).filter(outcome =>
    Object.values(sources).some(name => name === outcome.source),
  );
  return <section className="operational-card ch-health">
    <h3>{t("provider.clickhouse.health_title")}</h3>
    <ClickHouseTimeline rows={rows} />
    {rows.length === 0 && <p className="muted">{t("ui.clickhouse.empty_capture")}</p>}
    <SourceCoverage outcomes={outcomes} rows={rows} target={snapshot.identity ?? null} />
  </section>;
}
