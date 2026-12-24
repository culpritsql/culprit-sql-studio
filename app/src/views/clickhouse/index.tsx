import type { QueryStat } from "../../lib/report-workload";
import type { DatabaseIdentity } from "../../gen/DatabaseIdentity";
import type { EnginePanels } from "../engine-panels";
import { ArchiveQueryWorkers } from "./ArchiveQueryWorkers";
import { ClickHouseArchiveEvidence } from "./ClickHouseArchiveEvidence";
import { ClickHouseQueryWork } from "./ClickHouseExecutions";
import { ClickHouseHealth } from "./ClickHouseHealth";
import { queryResources } from "./query-measurements";

function ClickHouseQueryWorkPanel({ query, target }: { query: QueryStat; target: DatabaseIdentity | null }) {
  const resources = queryResources(query);
  return resources ? <ClickHouseQueryWork resources={resources} executions={query.executions} target={target} /> : null;
}

export const panels = Object.freeze<EnginePanels>({
  HealthLeadPanel: ClickHouseHealth,
  ArchivePanel: ClickHouseArchiveEvidence,
  ArchiveLookupPanel: ArchiveQueryWorkers,
  QueryWork: ClickHouseQueryWorkPanel,
});
