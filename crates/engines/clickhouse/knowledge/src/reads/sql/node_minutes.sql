/* culprit */
WITH toStartOfMinute({until:DateTime64(6, 'UTC')}) AS stop_minute,
    greatest(toStartOfMinute({since:DateTime64(6, 'UTC')} - INTERVAL 1 MICROSECOND) + INTERVAL 1 MINUTE, stop_minute - INTERVAL 60 MINUTE) AS start_minute,
    avgOrNullIf(value, metric = 'CGroupMaxCPU') AS cpu_limit
SELECT hostName() AS node, currentDatabase() AS database, toInt64(toUnixTimestamp(toStartOfMinute(event_time))) AS minute,
    if(cpu_limit > 0, (avgOrNullIf(value, metric = 'CGroupUserTime') + avgOrNullIf(value, metric = 'CGroupSystemTime')) / cpu_limit,
       NULL) AS quota_cpu_fraction,
    avgOrNullIf(value, metric = 'OSUserTimeNormalized') + avgOrNullIf(value, metric = 'OSSystemTimeNormalized') AS host_cpu_fraction,
    avgOrNullIf(value, metric = 'MemoryResident') AS resident_bytes,
    if(avgOrNullIf(value, metric = 'CGroupMemoryTotal') > 0 AND avgOrNullIf(value, metric = 'CGroupMemoryUsed') IS NOT NULL, greatest(0., avgOrNullIf(value, metric = 'CGroupMemoryTotal') - avgOrNullIf(value, metric = 'CGroupMemoryUsed')), NULL) AS cgroup_headroom_bytes,
    avgOrNullIf(value, metric = 'OSMemoryAvailable') AS host_available_bytes,
    if(minIf(value, metric = 'CGroupMemoryTotal') = maxIf(value, metric = 'CGroupMemoryTotal'),
       avgOrNullIf(value, metric = 'CGroupMemoryTotal'), NULL) AS cgroup_memory_limit_bytes,
    avgOrNullIf(value, metric = 'ReplicasSumMergesInQueue') AS queued_merges,
    avgOrNullIf(value, metric = 'ReplicasSumQueueSize') AS replica_queue
FROM system.asynchronous_metric_log
PREWHERE event_date BETWEEN toDate(start_minute, timezone()) AND toDate(stop_minute, timezone())
WHERE event_time >= start_minute AND event_time < stop_minute
    AND metric IN ('CGroupUserTime', 'CGroupSystemTime', 'CGroupMaxCPU', 'OSUserTimeNormalized', 'OSSystemTimeNormalized', 'MemoryResident', 'CGroupMemoryTotal', 'CGroupMemoryUsed', 'OSMemoryAvailable', 'ReplicasSumMergesInQueue', 'ReplicasSumQueueSize')
GROUP BY minute ORDER BY minute DESC LIMIT {row_limit:UInt32}
