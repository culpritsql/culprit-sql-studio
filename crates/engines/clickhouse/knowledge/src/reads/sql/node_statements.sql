/* culprit */
WITH (
    SELECT (groupArray(newest), groupArray((used_database, runs, threads_ms, new_parts, from_us, until_us)), any(whole)) FROM (
        SELECT *, (sum(threads_ms) OVER (), sum(new_parts) OVER ()) AS whole
        FROM (
            WITH toUnixTimestamp64Micro({since:DateTime64(6, 'UTC')}) AS since_us,
                toUnixTimestamp64Micro(query_start_time_microseconds) AS started_us, toUnixTimestamp64Micro(event_time_microseconds) AS ended_us,
                if(started_us >= since_us, 1., (ended_us - since_us) / (ended_us - started_us)) AS share,
                arrayFilter(name -> name != '_table_function', databases) AS used
            SELECT normalized_query_hash AS hash, if(empty(initial_user), user, initial_user) AS by_user,
                if(length(used) = 1, used[1], current_database) AS used_database, count() AS runs,
                toUInt64(round(sum(ProfileEvents['RealTimeMicroseconds'] * share) / 1000)) AS threads_ms,
                toUInt64(round(sum((ProfileEvents['InsertedWideParts'] + ProfileEvents['InsertedCompactParts']) * share))) AS new_parts,
                min(started_us) AS from_us, max(ended_us) AS until_us,
                argMax(cityHash64(query_id, event_time_microseconds), event_time_microseconds) AS newest
            FROM system.query_log
            PREWHERE event_date >= toDate({since:DateTime64(6, 'UTC')}, timezone()) AND event_date <= toDate({until:DateTime64(6, 'UTC')}, timezone())
                AND event_time >= toDateTime({since:DateTime64(6, 'UTC')}) AND event_time <= toDateTime({until:DateTime64(6, 'UTC')})
                AND event_time_microseconds >= {since:DateTime64(6, 'UTC')} AND event_time_microseconds < {until:DateTime64(6, 'UTC')}
                AND type IN ('QueryFinish', 'ExceptionWhileProcessing')
            WHERE NOT match(query_id, {culprit_id_pattern:String})
            GROUP BY hash, by_user, used_database)
        ORDER BY least(row_number() OVER (ORDER BY threads_ms DESC, hash, by_user, used_database),
            row_number() OVER (ORDER BY new_parts DESC, threads_ms DESC, hash, by_user, used_database)), threads_ms DESC, hash
        LIMIT {row_limit:UInt32})) AS shown,
    cityHash64(query_id, event_time_microseconds) AS run, indexOf(shown.1, run) AS nth, shown.2[nth] AS counted,
    normalizeQueryKeepNames(concat(query, '\n end_of_text')) AS without_values,
    endsWith(without_values, ' end_of_text') AS is_read_to_its_end,
    substring(without_values, 1, length(without_values) - length(' end_of_text')) AS normalized,
    length(normalized) <= {text_bytes:UInt32} AND NOT match(right(query, 48), {cut_text:String}) AS is_whole
SELECT hostName() AS node, toString(normalized_query_hash) AS family, if(empty(initial_user), user, initial_user) AS by_user,
    if(notEmpty(client_name), client_name, http_user_agent) AS application,
    if(notEmpty(client_hostname), client_hostname, toString(initial_address)) AS host,
    counted.1 AS used_database, counted.2 AS runs, counted.3 AS threads_ms, counted.4 AS new_parts, counted.5 AS from_us, counted.6 AS until_us,
    shown.3.1 AS all_threads_ms, shown.3.2 AS all_new_parts,
    if(is_read_to_its_end AND is_whole, normalized, '') AS statement, toUInt8(is_whole) AS statement_complete,
    toUInt8(is_read_to_its_end) AS statement_closed
FROM system.query_log
PREWHERE event_date >= toDate({since:DateTime64(6, 'UTC')}, timezone()) AND event_date <= toDate({until:DateTime64(6, 'UTC')}, timezone())
    AND event_time >= toDateTime({since:DateTime64(6, 'UTC')}) AND event_time <= toDateTime({until:DateTime64(6, 'UTC')})
    AND event_time_microseconds >= {since:DateTime64(6, 'UTC')} AND event_time_microseconds < {until:DateTime64(6, 'UTC')}
    AND type IN ('QueryFinish', 'ExceptionWhileProcessing') AND run IN (SELECT arrayJoin(shown.1))
WHERE NOT startsWith(query, '/* culprit */')
ORDER BY nth LIMIT 1 BY nth
