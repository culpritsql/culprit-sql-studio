import type { QueryStat } from "../../lib/report-workload";
import type { DatabaseIdentity } from "../../gen/DatabaseIdentity";
import type { NativeEngineViews } from "../engine-registry";
import { ArchiveQueryWorkers } from "./ArchiveQueryWorkers";
import { ClickHouseArchiveEvidence } from "./ClickHouseArchiveEvidence";
import { ClickHouseQueryWork } from "./ClickHouseExecutions";
import { ClickHouseHealth } from "./ClickHouseHealth";
import { executionWindowMeasurements } from "./query-measurements";

function ClickHouseQueryWorkPanel({ query, target }: { query: QueryStat; target: DatabaseIdentity | null }) {
  return query.costs?.clickhouse ? <ClickHouseQueryWork resources={query.costs.clickhouse} executions={query.executions} target={target} /> : null;
}

export const clickhouseViews: NativeEngineViews = {
  HealthLeadPanel: ClickHouseHealth,
  ArchivePanel: ClickHouseArchiveEvidence,
  ArchiveLookupPanel: ArchiveQueryWorkers,
  QueryWork: ClickHouseQueryWorkPanel,
  queryExecutionWindow: executionWindowMeasurements,
};
