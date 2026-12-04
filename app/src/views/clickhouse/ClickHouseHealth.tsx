import { ChevronRight, Database } from "lucide-react";
import { useState } from "react";
import { ClickHouseQueryWork, CollectorSelection, ExecutionDetails } from "./ClickHouseExecutions";
import { ClickHouseTimeline } from "./ClickHouseTimeline";
import { clickhouseSections, remainingObservations } from "./ClickHouseSections";
import "./clickhouse-health.css";
import type { ClickHouseObservation } from "../../gen/ClickHouseObservation";
import type { DatabaseIdentity } from "../../gen/DatabaseIdentity";
import type { Snapshot } from "../../gen/Snapshot";
import type { SourceOutcome } from "../../gen/SourceOutcome";
import { count, when } from "../../lib/format";
import { t } from "../../lib/i18n";
import { CLICKHOUSE_OBSERVATION_SOURCES } from "./observation-sources";

const sources = CLICKHOUSE_OBSERVATION_SOURCES satisfies Record<ClickHouseObservation["kind"], string>;

const pageSize = 10;

export function clickhouseObservations(snapshot: Pick<Snapshot, "observations">): ClickHouseObservation[] {
  const out: ClickHouseObservation[] = [];
  for (const obs of snapshot.observations ?? []) {
    if (obs.body.kind === "engine" && obs.body.data.engine === "clickhouse" && obs.body.data.fact.kind === "observation") {
      out.push(obs.body.data.fact.data);
    }
  }
  return out;
}

function recordLabel(point: ClickHouseObservation): string {
  switch (point.kind) {
    case "node-minute": case "activity-minute": return `${point.observation.node} · ${when(new Date(Number(point.observation.minute) * 1000).toISOString()).short}`;
    case "worker-pool-window": return point.observation.node;
    case "node-pressure": return point.observation.node;
    case "plan-comparison": return point.observation.family;
    case "part-retention": return point.observation.part_name;
    case "disk-space": return point.observation.disk;
    case "failure": return `${point.observation.exception_name} · ${point.observation.query_id}`;
    case "worker-execution": case "query-sample": return point.observation.query_id;
    case "execution-pressure": return `${point.observation.event} · ${point.observation.request.query_id}`;
    case "distributed-regression": return point.observation.family;
    case "view-event": return point.observation.view_name;
    case "execution": return point.observation.focus.query_id;
    case "query-family": return point.observation.sample.state === "available" ? point.observation.sample.text : point.observation.family;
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
  const [requestedPage, setPage] = useState(0);
  const page = Math.min(requestedPage, Math.max(0, Math.ceil(rows.length / pageSize) - 1));
  return <>
    {rows.slice(page * pageSize, (page + 1) * pageSize).map((point, index) =>
      <details key={page * pageSize + index}>
        <summary title={recordLabel(point)}><span className="ch-record-label">{recordLabel(point)}</span></summary>
        {point.kind === "query-family" && point.observation.sample.state === "available" && <pre>{point.observation.sample.text}</pre>}
        {point.kind === "query-family" && point.observation.resources ? <ClickHouseQueryWork resources={point.observation.resources} executions={Number(point.observation.executions)} target={target} /> :
        point.kind === "execution" ? <ExecutionDetails execution={point.observation} target={target} /> : <dl className="obs-fields">
          {Object.entries(point.observation).map(([name, value]) => <div key={name}>
            <dt><code>{name}</code></dt><dd style={{ overflowWrap: "anywhere", whiteSpace: "pre-wrap" }}>{fieldValue(value)}</dd>
          </div>)}
        </dl>}
        {point.kind === "execution-pressure" && <CollectorSelection request={point.observation.request} target={target} />}
        {point.kind === "failure" && <CollectorSelection request={point.observation} tables={point.observation.tables} target={target} />}
      </details>)}
    {rows.length > pageSize && <div className="actions">
      <button type="button" disabled={page === 0} onClick={() => setPage(page - 1)}>{t("ui.common.previous")}</button>
      <button type="button" disabled={(page + 1) * pageSize >= rows.length} onClick={() => setPage(page + 1)}>{t("ui.common.next")}</button>
    </div>}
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

export function ClickHouseHealth({ snapshot, report }: { snapshot: Snapshot; report?: object }) {
  const sections = clickhouseSections(report ?? snapshot, snapshot.id);
  const rows = clickhouseObservations(snapshot);
  const compatibilityRows = remainingObservations(rows, sections);
  const covered = new Set(sections.flatMap(section => section.header.sources.map(source => source.source)));
  const outcomes = (snapshot.sources ?? []).filter(outcome =>
    !covered.has(outcome.source) && Object.values(sources).some(name => name === outcome.source),
  );
  return <section className="operational-card ch-health">
    <h3>{t("provider.clickhouse.health_title")}</h3>
    <ClickHouseTimeline rows={rows} sections={sections} />
    {rows.length === 0 && sections.length === 0 && <p className="muted">{t("ui.clickhouse.empty_capture")}</p>}
    <SourceCoverage outcomes={outcomes} rows={compatibilityRows} target={snapshot.identity ?? null} />
  </section>;
}
