import type { QueryStat } from "../../lib/report-workload";
import type { DatabaseIdentity } from "../../gen/DatabaseIdentity";
import { t } from "../../lib/i18n";
import type { EnginePanels } from "../engine-panels";
import { EvidenceOrIssue } from "../../components/EvidenceOrIssue";
import { GroupPanels, type HealthLayout, type HealthPanelsProps } from "../../components/health-groups";
import { DocdbWork } from "@culpritsql/plan-viewer";
import { NodeResourcesView, RecordedNodes } from "./NodeResources";
import { IndexKeyDetail, TableSignalFacts } from "./Placement";
import { TerminationHistoryView } from "./TerminationHistory";
import { type ClusterWaits, clusterWaits } from "./health";
import { storageWork } from "./query-measurements";

type ClusterRow = { waits: ClusterWaits; queries: readonly QueryStat[] | undefined };

function NodeResourcesRow({ waits: { resources, nodeIssue } }: ClusterRow) {
  return <EvidenceOrIssue title={t("ui.node_resources.heading")} issue={nodeIssue}
    evidence={resources && <NodeResourcesView key={resources.observed_until} resources={resources} />} />;
}

function TerminationsRow({ waits: { terminations, terminationIssue }, queries }: ClusterRow) {
  return <EvidenceOrIssue title={t("ui.termination_history.heading")} issue={terminationIssue}
    evidence={terminations && <TerminationHistoryView key={terminations.requested_end} history={terminations} queries={queries} />} />;
}

const YUGABYTE_HEALTH: HealthLayout<ClusterRow> = {
  "cpu-memory": { "node-resources": NodeResourcesRow },
  failures: { terminations: TerminationsRow },
};

function YugabyteHealthPanels({ report, group }: HealthPanelsProps) {
  return <GroupPanels layout={YUGABYTE_HEALTH} group={group} props={{ waits: clusterWaits(report.snapshot), queries: report.snapshot.workload?.queries }} />;
}

function YugabyteQueryWork({ query }: { query: QueryStat; target: DatabaseIdentity | null }) {
  const docdb = storageWork(query);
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

export const panels = Object.freeze<EnginePanels>({
  SchemaTableFacts: TableSignalFacts,
  SchemaIndexKeyDetail: IndexKeyDetail,
  HealthPanels: YugabyteHealthPanels,
  ArchivePanel: RecordedNodes,
  QueryWork: YugabyteQueryWork,
});
