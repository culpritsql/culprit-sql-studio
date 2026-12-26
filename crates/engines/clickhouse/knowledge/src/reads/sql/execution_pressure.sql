/* culprit */
WITH {until:DateTime64(6, 'UTC')} AS upper_bound,
     greatest({since:DateTime64(6, 'UTC')}, upper_bound - toIntervalMinute({window_minutes:UInt32})) AS lower_bound,
     splitByChar(',', {pressure_events:String}) AS events,
     arrayMap(value -> toUInt64(value), splitByChar(',', {pressure_minima:String})) AS minima
SELECT CAST((hostName(), currentDatabase(), query_id, toUnixTimestamp64Micro(query_start_time_microseconds),
             toUnixTimestamp64Micro(event_time_microseconds)),
            'Tuple(node String, database String, query_id String, started_us Int64, ended_us Int64)') AS request,
       toString(normalized_query_hash) AS family, query_duration_ms,
       arrayJoin(arrayFilter((name, minimum) -> ProfileEvents[name] >= minimum, events, minima)) AS event,
       ProfileEvents[event] AS value
FROM system.query_log
PREWHERE event_date BETWEEN toDate(lower_bound, timezone()) AND toDate(upper_bound, timezone())
    AND event_time >= toDateTime(lower_bound) AND event_time <= toDateTime(upper_bound)
    AND event_time_microseconds >= lower_bound AND event_time_microseconds < upper_bound
    AND type = 'QueryFinish' AND is_initial_query = 1 AND query_duration_ms >= {min_duration_ms:UInt64}
    AND databases = [currentDatabase()] AND NOT match(query_id, {culprit_id_pattern:String})
    AND NOT startsWith(query, '/* culprit */')
ORDER BY query_duration_ms DESC, event_time_microseconds DESC, query_id, query_start_time_microseconds, event
LIMIT {row_limit:UInt32}
