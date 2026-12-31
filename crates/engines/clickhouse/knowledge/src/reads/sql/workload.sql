/* culprit */
WITH (
    SELECT (groupArray(hash),
        groupArray((executions, failures, elapsed_ms, max_ms, rows_read, bytes_read, rows_returned, max_memory_bytes, cpu_samples,
            total_cpu_us, latency_samples, p95_ms, first_started, last_started, stddev_ms, network_send_us)),
        groupArray(slowest), groupArray(largest), any(population),
        arrayDistinct(arrayConcat(groupArray(slowest), groupArray(largest), groupArray(newest)))) FROM (
        SELECT *, if(latency_samples > 0, p95, NULL) AS p95_ms,
            (sum(executions) OVER (), sum(elapsed_ms) OVER (), count() OVER ()) AS population
        FROM (
            WITH type = 'QueryFinish' AS successful, cityHash64(query_id, event_time_microseconds) AS run,
                ProfileEvents['UserTimeMicroseconds'] + ProfileEvents['SystemTimeMicroseconds'] AS cpu_us
            SELECT normalized_query_hash AS hash, count() AS executions, countIf(NOT successful) AS failures,
                sum(query_duration_ms) AS elapsed_ms, max(query_duration_ms) AS max_ms,
                sum(read_rows) AS rows_read, sum(read_bytes) AS bytes_read, sum(result_rows) AS rows_returned,
                max(memory_usage) AS max_memory_bytes, countIf(cpu_us > 0) AS cpu_samples, sum(cpu_us) AS total_cpu_us,
                countIf(successful) AS latency_samples, quantileTDigestIf(0.95)(query_duration_ms, successful) AS p95,
                stddevPop(query_duration_ms) AS stddev_ms,
                if(countIf(notEmpty(ProfileEvents)) = count(),
                    sum(ProfileEvents['NetworkSendElapsedMicroseconds']), NULL) AS network_send_us,
                argMaxIf(run, query_duration_ms, successful) AS slowest, argMaxIf(run, memory_usage, successful) AS largest,
                argMax(run, event_time_microseconds) AS newest,
                toString(min(query_start_time_microseconds), 'UTC') AS first_started,
                toString(max(query_start_time_microseconds), 'UTC') AS last_started
            FROM system.query_log
            PREWHERE event_date >= toDate({since:DateTime64(6, 'UTC')}, timezone()) AND event_date <= toDate({until:DateTime64(6, 'UTC')}, timezone())
                AND event_time >= toDateTime({since:DateTime64(6, 'UTC')}) AND event_time <= toDateTime({until:DateTime64(6, 'UTC')})
                AND event_time_microseconds >= {since:DateTime64(6, 'UTC')} AND event_time_microseconds < {until:DateTime64(6, 'UTC')}
                AND type IN ('QueryFinish', 'ExceptionWhileProcessing', 'ExceptionBeforeStart') AND is_initial_query = 1
            WHERE databases = [currentDatabase()] AND NOT match(query_id, {culprit_id_pattern:String})
            GROUP BY hash)
        ORDER BY least(
            row_number() OVER (ORDER BY elapsed_ms DESC, hash),
            row_number() OVER (ORDER BY if(cpu_samples = executions, toNullable(total_cpu_us), NULL) DESC NULLS LAST, elapsed_ms DESC, hash),
            row_number() OVER (ORDER BY max_memory_bytes DESC, elapsed_ms DESC, hash),
            row_number() OVER (ORDER BY bytes_read DESC, elapsed_ms DESC, hash),
            row_number() OVER (ORDER BY p95_ms DESC NULLS LAST, elapsed_ms DESC, hash)
        ), elapsed_ms DESC, hash
        LIMIT {row_limit:UInt32})) AS shown,
    indexOf(shown.1, normalized_query_hash) AS nth, shown.2[nth] AS counted,
    cityHash64(query_id, event_time_microseconds) AS run, NOT startsWith(query, '/* culprit */') AS is_theirs,
    (query_id, toUnixTimestamp64Micro(query_start_time_microseconds), toUnixTimestamp64Micro(event_time_microseconds),
        query_duration_ms, read_rows, read_bytes, written_rows, written_bytes, memory_usage,
        mapFilter((k, v) -> has(splitByChar(',', {profile_events:String}), k), ProfileEvents), arraySlice(tables, 1, 32),
        if(notEmpty(log_comment) AND has(splitByChar(',', {endpoint_labels:String}), log_comment), log_comment, NULL)) AS example
SELECT hostName() AS node, toString(normalized_query_hash) AS family, counted.1 AS executions, counted.2 AS failures,
    counted.3 AS elapsed_ms, counted.4 AS max_ms, counted.5 AS rows_read, counted.6 AS bytes_read, counted.7 AS rows_returned,
    counted.8 AS max_memory_bytes, counted.9 AS cpu_samples, counted.10 AS total_cpu_us, counted.11 AS latency_samples,
    counted.12 AS p95_ms, counted.13 AS first_started, counted.14 AS last_started,
    counted.15 AS stddev_ms, counted.16 AS network_send_us,
    arrayDistinct(arrayConcat(groupArrayIf(1)(example, is_theirs AND run = shown.3[nth]),
        groupArrayIf(1)(example, is_theirs AND run = shown.4[nth]))) AS examples,
    argMaxIf(substring(query, 1, {text_bytes:UInt32}), event_time_microseconds, is_theirs) AS sample_sql,
    toUInt8(argMaxIf(length(query) <= {text_bytes:UInt32} AND NOT match(right(query, 48), {cut_text:String}),
        event_time_microseconds, is_theirs)) AS sample_complete,
    shown.5.1 AS population_executions, shown.5.2 AS population_elapsed_ms, shown.5.3 AS population_families
FROM system.query_log
PREWHERE event_date >= toDate({since:DateTime64(6, 'UTC')}, timezone()) AND event_date <= toDate({until:DateTime64(6, 'UTC')}, timezone())
    AND event_time >= toDateTime({since:DateTime64(6, 'UTC')}) AND event_time <= toDateTime({until:DateTime64(6, 'UTC')})
    AND event_time_microseconds >= {since:DateTime64(6, 'UTC')} AND event_time_microseconds < {until:DateTime64(6, 'UTC')}
    AND type IN ('QueryFinish', 'ExceptionWhileProcessing', 'ExceptionBeforeStart') AND is_initial_query = 1
    AND run IN (SELECT arrayJoin(shown.6))
GROUP BY normalized_query_hash
HAVING countIf(is_theirs) > 0
ORDER BY nth
