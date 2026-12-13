import type { ActivityHistory } from "../../gen/ActivityHistory";
import type { DatabaseIdentity } from "../../gen/DatabaseIdentity";
import type { NodeResources } from "../../gen/NodeResources";
import type { QueryStat } from "../../gen/QueryStat";
import type { Report } from "../../gen/Report";
import type { Snapshot } from "../../gen/Snapshot";
import type { TerminationHistory } from "../../gen/TerminationHistory";
import { t } from "../../lib/i18n";
import type { NativeEngineViews } from "../engine-registry";
import { DocdbWork } from "@culpritsql/plan-viewer";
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

type WaitEvidenceSnapshot = Pick<Snapshot, "server" | "observations" | "sources">;

function clusterWaits(snapshot: WaitEvidenceSnapshot) {
  let resources: NodeResources | null = null;
  let terminations: TerminationHistory | null = null;
  if (snapshot.server?.engine !== "yugabyte") return { resources, terminations, nodeIssue: null, terminationIssue: null };
  for (const { body } of snapshot.observations ?? []) {
    if (body.kind !== "engine" || body.data.engine !== "yugabyte") continue;
    const fact = body.data.fact;
    if (fact.kind === "node-resources") resources ??= fact.data;
    if (fact.kind === "termination-history") terminations ??= fact.data;
  }
  const problem = (source: string) => snapshot.sources?.find((row) =>
    row.source === source && (row.state === "unavailable" || row.state === "partial")) ?? null;
  return {
    resources, terminations,
    nodeIssue: resources ? null : problem("docdb-node-resources"),
    terminationIssue: terminations ? null : problem("docdb-terminations"),
  };
}

function YugabyteOperationalHealthLeadCards({ report }: { report: Report }) {
  const { resources, terminations, nodeIssue, terminationIssue } = clusterWaits(report.snapshot);
  return <>
    {resources
      ? <NodeResourcesView key={resources.observed_until} resources={resources} />
      : nodeIssue && <div className="operational-card">
          <h4>{t("ui.operational_health.node_resources_unavailable")}</h4>
          <p>{nodeIssue.reason?.text}</p>
        </div>}
    {terminations
      ? <TerminationHistoryView key={terminations.requested_end} history={terminations} report={report} />
      : terminationIssue && <div className="operational-card">
          <h4>{t("ui.operational_health.terminations_unavailable")}</h4>
          <p>{terminationIssue.reason?.text}</p>
        </div>}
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
    const { resources, terminations, nodeIssue, terminationIssue } = clusterWaits(report.snapshot);
    return Boolean(resources || terminations || nodeIssue || terminationIssue);
  },
  OperationalHealthLeadCards: YugabyteOperationalHealthLeadCards,
  QueryWork: YugabyteQueryWork,
  queryStorageEntries: measuredStorageEntries,
  extractActivityHistory: yugabyteActivityHistory,
  hasTerminationHistory: (snapshot) => Boolean(clusterWaits(snapshot).terminations),
  resolveNodeHealthSummary: (snapshot) => {
    const { resources, nodeIssue } = clusterWaits(snapshot);
    if (!resources && !nodeIssue) return null;
    return resources?.nodes.some((n) => n.available) ? "available" : "unavailable";
  },
};
