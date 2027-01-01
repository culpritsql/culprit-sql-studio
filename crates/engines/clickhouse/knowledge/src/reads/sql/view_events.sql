/* culprit */
SELECT hostName() AS node, currentDatabase() AS database, view_name, view_target, initial_query_id,
    toUnixTimestamp64Micro(event_time_microseconds) AS ended_us, view_duration_ms,
    toString(status) AS outcome, exception_code, read_rows, written_rows,
    if(mapContains(ProfileEvents, 'UserTimeMicroseconds') OR mapContains(ProfileEvents, 'SystemTimeMicroseconds'),
       ProfileEvents['UserTimeMicroseconds'] + ProfileEvents['SystemTimeMicroseconds'], NULL) AS cpu_us
FROM system.query_views_log
PREWHERE event_date BETWEEN toDate({since:DateTime64(6, 'UTC')}, timezone()) AND toDate({until:DateTime64(6, 'UTC')}, timezone())
    AND event_time >= toDateTime({since:DateTime64(6, 'UTC')}) AND event_time <= toDateTime({until:DateTime64(6, 'UTC')})
WHERE event_time_microseconds >= {since:DateTime64(6, 'UTC')} AND event_time_microseconds < {until:DateTime64(6, 'UTC')}
    AND view_type = 'Materialized'
    AND replaceAll(view_name, '`', '') IN (SELECT concat(database, '.', name) FROM system.tables WHERE database = currentDatabase() AND engine = 'MaterializedView')
    AND (status IN ('ExceptionBeforeStart','ExceptionWhileProcessing') OR (status = 'QueryFinish' AND view_duration_ms >= {slow_ms:UInt64}))
    AND NOT match(initial_query_id, {culprit_id_pattern:String})
ORDER BY exception_code != 0 DESC, view_duration_ms DESC, event_time_microseconds DESC, initial_query_id, view_name
LIMIT {row_limit:UInt32}
