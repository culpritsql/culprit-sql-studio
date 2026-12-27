/* culprit */
WITH toStartOfMinute({until:DateTime64(6, 'UTC')}) AS stop_minute,
    greatest(toStartOfMinute({since:DateTime64(6, 'UTC')} - INTERVAL 1 MICROSECOND) + INTERVAL 1 MINUTE, stop_minute - INTERVAL 60 MINUTE) AS start_minute
SELECT hostName() AS node, currentDatabase() AS database, toInt64(toUnixTimestamp(toStartOfMinute(event_time))) AS minute,
    max(CurrentMetric_Query) AS running_queries, max(CurrentMetric_Merge) AS merges,
    max(CurrentMetric_PartMutation) AS mutations, max(CurrentMetric_ReplicatedFetch) AS replica_fetches,
    sum(ProfileEvent_ThreadPoolReaderPageCacheMiss) AS disk_reads,
    sum(ProfileEvent_ThreadPoolReaderPageCacheMissElapsedMicroseconds) AS disk_read_us,
    sum(ProfileEvent_ThreadPoolReaderPageCacheMissBytes) AS disk_read_bytes
FROM system.metric_log
PREWHERE event_date BETWEEN toDate(start_minute, timezone()) AND toDate(stop_minute, timezone())
WHERE event_time >= start_minute AND event_time < stop_minute
GROUP BY minute ORDER BY minute DESC LIMIT {row_limit:UInt32}
