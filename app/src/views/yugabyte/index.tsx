import type { QueryStat } from "../../lib/report-workload";
import type { DatabaseIdentity } from "../../gen/DatabaseIdentity";
import type { Report } from "../../gen/Report";
import { t } from "../../lib/i18n";
import type { EnginePanels } from "../engine-panels";
import { DocdbWork } from "@culpritsql/plan-viewer";
import { NodeResourcesView } from "./NodeResources";
import { IndexKeyDetail, TableSignalFacts } from "./Placement";
import { TerminationHistoryView } from "./TerminationHistory";
import { clusterWaits } from "./health";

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

export const panels = Object.freeze<EnginePanels>({
  SchemaTableFacts: TableSignalFacts,
  SchemaIndexKeyDetail: IndexKeyDetail,
  OperationalHealthLeadCards: YugabyteOperationalHealthLeadCards,
  QueryWork: YugabyteQueryWork,
});
