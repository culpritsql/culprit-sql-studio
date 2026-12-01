import clickhouseSources from "../gen/clickhouse-observation-sources.json" with { type: "json" };
import sourceIds from "../gen/source-ids.json" with { type: "json" };

/** Generated canonical source-ID constants exported by `culprit-core`. */
export const SOURCE_IDS = sourceIds;
export const CLICKHOUSE_OBSERVATION_SOURCES = clickhouseSources;
