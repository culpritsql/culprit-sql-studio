import type { ActivityHistory } from "../../gen/ActivityHistory";
import type { DatabaseIdentity } from "../../gen/DatabaseIdentity";
import type { NodeResources } from "../../gen/NodeResources";
import type { QueryStat } from "../../gen/QueryStat";
import type { Report } from "../../gen/Report";
import type { Snapshot } from "../../gen/Snapshot";
import type { TerminationHistory } from "../../gen/TerminationHistory";
import { t } from "../../lib/i18n";
import type { NativeEngineViews } from "../engine-registry";
import { DocdbWork } from "./DocdbWork";
import { NodeResourcesView } from "./NodeResources";
import { IndexKeyDetail, TableSignalFacts } from "./Placement";
import { measuredStorageEntries } from "./query-measurements";
import { TerminationHistoryView } from "./TerminationHistory";

type HasObservations = Pick<Snapshot, "observations">;

export function yugabyteActivityHistory(snapshot: HasObservations): ActivityHistory | null {
  for (const obs of snapshot.observations ?? []) {
    if (obs.body.kind === "engine" && obs.body.data.engine === "yugabyte" && obs.body.data.fact.kind === "activity-history") {
      return obs.body.data.fact.data;
    }
  }
  return null;
}

export function yugabyteTerminationHistory(snapshot: HasObservations): TerminationHistory | null {
  for (const obs of snapshot.observations ?? []) {
    if (obs.body.kind === "engine" && obs.body.data.engine === "yugabyte" && obs.body.data.fact.kind === "termination-history") {
      return obs.body.data.fact.data;
    }
  }
  return null;
}

export function yugabyteNodeResources(snapshot: HasObservations): NodeResources | null {
  for (const obs of snapshot.observations ?? []) {
    if (obs.body.kind === "engine" && obs.body.data.engine === "yugabyte" && obs.body.data.fact.kind === "node-resources") {
      return obs.body.data.fact.data;
    }
  }
  return null;
}

function YugabyteOperationalHealthLeadCards({ report }: { report: Report }) {
  const s = report.snapshot;
  const resources = yugabyteNodeResources(s);
  const terminations = yugabyteTerminationHistory(s);
  return <>
    {resources
      ? <NodeResourcesView key={resources.observed_until} resources={resources} />
      : s.sources?.filter((src) => src.source === "docdb-node-resources" && src.state === "unavailable").map((src) => (
        <div className="operational-card" key={src.source}>
          <h4>{t("ui.operational_health.node_resources_unavailable")}</h4>
          <p>{src.reason?.text}</p>
        </div>
      ))}
    {terminations
      ? <TerminationHistoryView key={terminations.requested_end} history={terminations} report={report} />
      : s.sources?.filter((src) => src.source === "docdb-terminations" && src.state === "unavailable").map((src) => (
        <div className="operational-card" key={src.source}>
          <h4>{t("ui.operational_health.terminations_unavailable")}</h4>
          <p>{src.reason?.text}</p>
        </div>
      ))}
  </>;
}

function YugabyteQueryWork({ query }: { query: QueryStat; target: DatabaseIdentity | null }) {
  const docdb = query.costs?.docdb;
  if (!docdb) return null;
  // The viewer displays rounded per-run values. Retained retry counters stay exact on the wire.
  const retries = (value: string | null) => value == null ? null : Number(value);
  return <DocdbWork metrics={{
    ...docdb,
    retries: retries(docdb.retries),
    conflict_retries: retries(docdb.conflict_retries),
    read_restarts: retries(docdb.read_restarts),
  }} basis="workload" runs={query.executions} />;
}

export const yugabyteViews: NativeEngineViews = {
  defaultSchema: "public",
  waitHistoryReason: (snapshot) => snapshot.sources?.find((source) => source.source === "docdb-activity-history")?.reason?.text,
  SchemaTableFacts: TableSignalFacts,
  SchemaIndexKeyDetail: IndexKeyDetail,
  hasOperationalHealth: (report: Report) => {
    const s = report.snapshot;
    return Boolean(yugabyteTerminationHistory(s))
      || Boolean(yugabyteNodeResources(s))
      || Boolean(s.sources?.some((src) => ["docdb-terminations", "docdb-node-resources"].includes(src.source) && src.state === "unavailable"));
  },
  OperationalHealthLeadCards: YugabyteOperationalHealthLeadCards,
  QueryWork: YugabyteQueryWork,
  queryStorageEntries: measuredStorageEntries,
  extractActivityHistory: yugabyteActivityHistory,
  hasTerminationHistory: (snapshot) => Boolean(yugabyteTerminationHistory(snapshot)),
  resolveNodeHealthSummary: (snapshot) => {
    const resources = yugabyteNodeResources(snapshot);
    const resourceMissing = snapshot.sources?.some((s) => s.source === "docdb-node-resources" && s.state === "unavailable") ?? false;
    if (!resources && !resourceMissing) return null;
    return resources?.nodes.some((n) => n.available) ? "available" : "unavailable";
  },
};
