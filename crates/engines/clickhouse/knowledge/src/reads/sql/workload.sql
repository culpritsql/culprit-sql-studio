/* culprit */
WITH (
    SELECT (groupArray(hash),
        groupArray((executions, failures, elapsed_ms, max_ms, rows_read, bytes_read, rows_returned, max_memory_bytes, cpu_samples,
            total_cpu_us, latency_samples, p95_ms, first_started, last_started, stddev_ms, network_send_us,
            [runs_0, runs_1, ms_0, ms_1, cpu_0, cpu_1, unmeasured_0, unmeasured_1], bytes_written)),
        groupArray(slowest), groupArray(largest), any(population),
        arrayDistinct(arrayConcat(groupArray(slowest), groupArray(largest), groupArray(newest)))) FROM (
        SELECT *, if(latency_samples > 0, p95, NULL) AS p95_ms,
            (sum(executions) OVER (), sum(elapsed_ms) OVER (), count() OVER (),
                sum(runs_0) OVER (), sum(runs_1) OVER (), sum(ms_0) OVER (), sum(ms_1) OVER (), sum(cpu_0) OVER (), sum(cpu_1) OVER (),
                sum(unmeasured_0) OVER (), sum(unmeasured_1) OVER (), countIf(runs_0 > 0) OVER (), countIf(runs_1 > 0) OVER ()) AS population
        FROM (
            WITH type = 'QueryFinish' AS successful, cityHash64(query_id, event_time_microseconds) AS run,
                ProfileEvents['UserTimeMicroseconds'] + ProfileEvents['SystemTimeMicroseconds'] AS cpu_us,
                empty(ProfileEvents) AND type != 'ExceptionBeforeStart' AS is_unmeasured,
                intDiv(toUnixTimestamp64Micro(event_time_microseconds), 300000000) - {first_part:Int64} AS part
            SELECT normalized_query_hash AS hash, count() AS executions, countIf(NOT successful) AS failures,
                sum(query_duration_ms) AS elapsed_ms, max(query_duration_ms) AS max_ms,
                sum(read_rows) AS rows_read, sum(read_bytes) AS bytes_read, sum(result_rows) AS rows_returned,
                sum(written_bytes) AS bytes_written,
                max(memory_usage) AS max_memory_bytes, countIf(cpu_us > 0) AS cpu_samples, sum(cpu_us) AS total_cpu_us,
                countIf(successful) AS latency_samples, quantileTDigestIf(0.95)(query_duration_ms, successful) AS p95,
                stddevPop(query_duration_ms) AS stddev_ms,
                if(countIf(notEmpty(ProfileEvents)) = count(),
                    sum(ProfileEvents['NetworkSendElapsedMicroseconds']), NULL) AS network_send_us,
                argMaxIf(run, query_duration_ms, successful) AS slowest, argMaxIf(run, memory_usage, successful) AS largest,
                argMax(run, event_time_microseconds) AS newest,
                countIf(part = 0) AS runs_0, sumIf(query_duration_ms, part = 0) AS ms_0, sumIf(cpu_us, part = 0) AS cpu_0,
                countIf(part = 1) AS runs_1, sumIf(query_duration_ms, part = 1) AS ms_1, sumIf(cpu_us, part = 1) AS cpu_1,
                countIf(is_unmeasured AND part = 0) AS unmeasured_0, countIf(is_unmeasured AND part = 1) AS unmeasured_1,
                toString(min(query_start_time_microseconds), 'UTC') AS first_started,
                toString(max(query_start_time_microseconds), 'UTC') AS last_started
            FROM system.query_log
            PREWHERE event_date >= toDate({since:DateTime64(6, 'UTC')}, timezone()) AND event_date <= toDate({until:DateTime64(6, 'UTC')}, timezone())
                AND event_time >= toDateTime({since:DateTime64(6, 'UTC')}) AND event_time <= toDateTime({until:DateTime64(6, 'UTC')})
                AND event_time_microseconds >= {since:DateTime64(6, 'UTC')} AND event_time_microseconds < {until:DateTime64(6, 'UTC')}
                AND type IN ('QueryFinish', 'ExceptionWhileProcessing', 'ExceptionBeforeStart') AND is_initial_query = 1
            WHERE has(databases, currentDatabase()) AND length(databases) = 1 + has(databases, '_table_function') AND NOT match(query_id, {culprit_id_pattern:String})
            GROUP BY hash)
        ORDER BY least(
            row_number() OVER (ORDER BY elapsed_ms DESC, hash),
            row_number() OVER (ORDER BY if(cpu_samples = executions, toNullable(total_cpu_us), NULL) DESC NULLS LAST, elapsed_ms DESC, hash),
            row_number() OVER (ORDER BY max_memory_bytes DESC, elapsed_ms DESC, hash),
            row_number() OVER (ORDER BY bytes_read DESC, elapsed_ms DESC, hash),
            row_number() OVER (ORDER BY bytes_written DESC, elapsed_ms DESC, hash),
            row_number() OVER (ORDER BY p95_ms DESC NULLS LAST, elapsed_ms DESC, hash)
        ), elapsed_ms DESC, hash
        LIMIT {row_limit:UInt32})) AS shown,
    indexOf(shown.1, normalized_query_hash) AS nth, shown.2[nth] AS counted,
    cityHash64(query_id, event_time_microseconds) AS run, NOT startsWith(query, '/* culprit */') AS is_theirs,
    (query_id, toUnixTimestamp64Micro(query_start_time_microseconds), toUnixTimestamp64Micro(event_time_microseconds),
        query_duration_ms, read_rows, read_bytes, written_rows, written_bytes, memory_usage,
        mapFilter((k, v) -> has(splitByChar(',', {profile_events:String}), k), ProfileEvents), arraySlice(tables, 1, 32),
        user, if(notEmpty(client_name), client_name, http_user_agent), if(notEmpty(client_hostname), client_hostname, toString(address)),
        if(notEmpty(log_comment) AND has(splitByChar(',', {endpoint_labels:String}), log_comment), log_comment, NULL)) AS example
SELECT hostName() AS node, toString(normalized_query_hash) AS family, counted.1 AS executions, counted.2 AS failures,
    counted.3 AS elapsed_ms, counted.4 AS max_ms, counted.5 AS rows_read, counted.6 AS bytes_read, counted.7 AS rows_returned,
    counted.8 AS max_memory_bytes, counted.9 AS cpu_samples, counted.10 AS total_cpu_us, counted.11 AS latency_samples,
    counted.12 AS p95_ms, counted.13 AS first_started, counted.14 AS last_started,
    counted.15 AS stddev_ms, counted.16 AS network_send_us, counted.17 AS parts, counted.18 AS bytes_written,
    arrayDistinct(arrayConcat(groupArrayIf(1)(example, is_theirs AND run = shown.3[nth]),
        groupArrayIf(1)(example, is_theirs AND run = shown.4[nth]))) AS examples,
    argMaxIf(substring(query, 1, {text_bytes:UInt32}), event_time_microseconds, is_theirs) AS sample_sql,
    toUInt8(argMaxIf(length(query) <= {text_bytes:UInt32} AND NOT match(right(query, 48), {cut_text:String}),
        event_time_microseconds, is_theirs)) AS sample_complete,
    shown.5.1 AS population_executions, shown.5.2 AS population_elapsed_ms, shown.5.3 AS population_families,
    [shown.5.4, shown.5.5, shown.5.6, shown.5.7, shown.5.8, shown.5.9, shown.5.10, shown.5.11, shown.5.12, shown.5.13] AS population_parts
FROM system.query_log
PREWHERE event_date >= toDate({since:DateTime64(6, 'UTC')}, timezone()) AND event_date <= toDate({until:DateTime64(6, 'UTC')}, timezone())
    AND event_time >= toDateTime({since:DateTime64(6, 'UTC')}) AND event_time <= toDateTime({until:DateTime64(6, 'UTC')})
    AND event_time_microseconds >= {since:DateTime64(6, 'UTC')} AND event_time_microseconds < {until:DateTime64(6, 'UTC')}
    AND type IN ('QueryFinish', 'ExceptionWhileProcessing', 'ExceptionBeforeStart') AND is_initial_query = 1
    AND run IN (SELECT arrayJoin(shown.6))
GROUP BY normalized_query_hash
HAVING countIf(is_theirs) > 0
ORDER BY nth
