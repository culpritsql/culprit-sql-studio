/* culprit */
SELECT hostname AS node, currentDatabase() AS database, query_id,
    toUnixTimestamp64Micro(event_time_microseconds) AS sampled_us,
    memory_usage, peak_memory_usage, ProfileEvent_ExternalSortWritePart AS sort_spills,
    ProfileEvent_ExternalAggregationWritePart AS aggregation_spills
FROM system.query_metric_log
PREWHERE event_date BETWEEN toDate({since:DateTime64(6, 'UTC')}, timezone()) AND toDate({until:DateTime64(6, 'UTC')}, timezone())
    AND event_time >= toDateTime({since:DateTime64(6, 'UTC')}) AND event_time <= toDateTime({until:DateTime64(6, 'UTC')})
WHERE hostname = {node:String} AND query_id = {query_id:String}
    AND event_time_microseconds BETWEEN {since:DateTime64(6, 'UTC')} AND {until:DateTime64(6, 'UTC')}
ORDER BY event_time_microseconds DESC
LIMIT {row_limit:UInt32}
