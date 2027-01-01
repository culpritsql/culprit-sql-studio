/* culprit */
WITH {until:DateTime64(6, 'UTC')} AS upper, {since:DateTime64(6, 'UTC')} AS boundary, {compared_since:DateTime64(6, 'UTC')} AS lower,
    tuple(query_duration_ms, toUnixTimestamp64Micro(event_time_microseconds), query_id,
        toUnixTimestamp64Micro(query_start_time_microseconds)) AS candidate,
    maxIf(candidate, event_time_microseconds < boundary) AS earlier_witness,
    maxIf(candidate, event_time_microseconds >= boundary) AS recent_witness
SELECT hostName() AS node, currentDatabase() AS database, toString(normalized_query_hash) AS family,
    toUnixTimestamp64Micro(lower) AS from_us, toUnixTimestamp64Micro(boundary) AS boundary_us, toUnixTimestamp64Micro(upper) AS until_us,
    countIf(event_time_microseconds < boundary) AS earlier_runs, countIf(event_time_microseconds >= boundary) AS recent_runs,
    sumIf(query_duration_ms, event_time_microseconds < boundary) AS earlier_ms,
    sumIf(query_duration_ms, event_time_microseconds >= boundary) AS recent_ms,
    sumIf(read_rows, event_time_microseconds < boundary) AS earlier_rows, sumIf(read_rows, event_time_microseconds >= boundary) AS recent_rows,
    tuple(earlier_witness.3, earlier_witness.4, earlier_witness.2) AS earlier_example,
    tuple(recent_witness.3, recent_witness.4, recent_witness.2) AS example
FROM system.query_log
PREWHERE event_date BETWEEN toDate(lower, timezone()) AND toDate(upper, timezone())
    AND event_time >= toDateTime(lower) AND event_time <= toDateTime(upper)
    AND event_time_microseconds >= lower AND event_time_microseconds < upper
    AND is_initial_query = 1 AND type = 'QueryFinish' AND has(databases, currentDatabase()) AND length(databases) = 1 + has(databases, '_table_function')
    AND (hasAny(used_table_functions, ['remote','remoteSecure','cluster','clusterAllReplicas'])
        OR hasAny(tables, (SELECT groupArray(concat(database, '.', name)) FROM system.tables WHERE database = currentDatabase() AND engine = 'Distributed')))
WHERE NOT match(query_id, {culprit_id_pattern:String}) AND NOT startsWith(query, '/* culprit */')
GROUP BY normalized_query_hash
HAVING earlier_runs >= {min_runs:UInt64} AND recent_runs >= {min_runs:UInt64}
    AND recent_ms / recent_runs >= greatest(earlier_ms / earlier_runs * {factor:Float64}, earlier_ms / earlier_runs + {delta_ms:UInt64})
ORDER BY (recent_ms / recent_runs - earlier_ms / earlier_runs) * recent_runs DESC, normalized_query_hash
LIMIT {row_limit:UInt32}
