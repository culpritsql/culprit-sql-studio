/* culprit */
SELECT hostName() AS node, currentDatabase() AS database, query_id, initial_query_id,
    toUnixTimestamp64Micro(initial_query_start_time_microseconds) AS initial_started_us,
    toUnixTimestamp64Micro(query_start_time_microseconds) AS started_us,
    toUnixTimestamp64Micro(event_time_microseconds) AS ended_us, query_duration_ms,
    read_rows, read_bytes, memory_usage, exception_code
FROM system.query_log
PREWHERE event_date BETWEEN toDate({since:DateTime64(6, 'UTC')}, timezone()) AND toDate({until:DateTime64(6, 'UTC')}, timezone())
    AND event_time >= toDateTime({since:DateTime64(6, 'UTC')}) AND event_time <= toDateTime({until:DateTime64(6, 'UTC')})
    AND event_time_microseconds >= {since:DateTime64(6, 'UTC')} AND event_time_microseconds < {until:DateTime64(6, 'UTC')}
    AND is_initial_query = 0
    AND type IN ('QueryFinish','ExceptionWhileProcessing','ExceptionBeforeStart')
WHERE has(databases, currentDatabase()) AND length(databases) = 1 + has(databases, '_table_function') AND notEmpty(initial_query_id)
    AND NOT match(initial_query_id, {culprit_id_pattern:String}) AND NOT startsWith(query, '/* culprit */')
ORDER BY exception_code != 0 DESC, query_duration_ms DESC, event_time_microseconds DESC, query_id
LIMIT {row_limit:UInt32}
