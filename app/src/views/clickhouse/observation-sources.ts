import sourceNames from "../../gen/clickhouse-observation-sources.json" with { type: "json" };
import type { ClickHouseObservation } from "../../gen/ClickHouseObservation";

export const CLICKHOUSE_OBSERVATION_SOURCES = sourceNames;
export const QUERY_FAMILY_OBSERVATION = "query-family" satisfies ClickHouseObservation["kind"];
export const DISK_SPACE_OBSERVATION = "disk-space" satisfies ClickHouseObservation["kind"];
