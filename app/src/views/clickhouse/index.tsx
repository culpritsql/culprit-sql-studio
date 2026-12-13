import type { QueryStat } from "../../lib/report-workload";
import type { DatabaseIdentity } from "../../gen/DatabaseIdentity";
import type { EnginePanels } from "../engine-panels";
import { ArchiveQueryWorkers } from "./ArchiveQueryWorkers";
import { ClickHouseArchiveEvidence } from "./ClickHouseArchiveEvidence";
import { ClickHouseQueryWork } from "./ClickHouseExecutions";
import { ClickHouseHealth } from "./ClickHouseHealth";

function ClickHouseQueryWorkPanel({ query, target }: { query: QueryStat; target: DatabaseIdentity | null }) {
  return query.costs?.clickhouse ? <ClickHouseQueryWork resources={query.costs.clickhouse} executions={query.executions} target={target} /> : null;
}

export const panels = Object.freeze<EnginePanels>({
  HealthLeadPanel: ClickHouseHealth,
  ArchivePanel: ClickHouseArchiveEvidence,
  ArchiveLookupPanel: ArchiveQueryWorkers,
  QueryWork: ClickHouseQueryWorkPanel,
});
