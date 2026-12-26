/* culprit */
WITH requests AS (
    SELECT normalized_query_hash, query, query_duration_ms, query_start_time_microseconds, event_time_microseconds,
        if(notEmpty(log_comment) AND has(splitByChar(',', {endpoint_labels:String}), log_comment), log_comment, NULL) AS endpoint_label, arraySlice(tables, 1, 32) AS referenced_tables,
        type, read_rows, read_bytes, result_rows, memory_usage, query_id, written_rows, written_bytes,
        mapContains(ProfileEvents, 'UserTimeMicroseconds') OR mapContains(ProfileEvents, 'SystemTimeMicroseconds') AS cpu_recorded,
        ProfileEvents['UserTimeMicroseconds'] + ProfileEvents['SystemTimeMicroseconds'] AS cpu_us,
        mapFilter((k,v) -> has(splitByChar(',', {profile_events:String}), k), ProfileEvents) AS counters
    FROM system.query_log
PREWHERE event_date >= toDate({since:DateTime64(6, 'UTC')}, timezone()) AND event_date <= toDate({until:DateTime64(6, 'UTC')}, timezone())
    AND event_time >= toDateTime({since:DateTime64(6, 'UTC')}) AND event_time <= toDateTime({until:DateTime64(6, 'UTC')})
WHERE event_time_microseconds >= {since:DateTime64(6, 'UTC')} AND event_time_microseconds < {until:DateTime64(6, 'UTC')}
    AND type IN ('QueryFinish', 'ExceptionWhileProcessing', 'ExceptionBeforeStart')
    AND is_initial_query = 1 AND databases = [currentDatabase()]
    AND NOT match(query_id, {culprit_id_pattern:String}) AND NOT startsWith(query, '/* culprit */')
),
families AS (
    WITH type = 'QueryFinish' AS successful,
        (query_id, toUnixTimestamp64Micro(query_start_time_microseconds), toUnixTimestamp64Micro(event_time_microseconds),
         query_duration_ms, read_rows, read_bytes, written_rows, written_bytes, memory_usage, counters, referenced_tables, endpoint_label) AS example
    SELECT toString(normalized_query_hash) AS family, count() AS executions, countIf(NOT successful) AS failures,
        sum(query_duration_ms) AS elapsed_ms, max(query_duration_ms) AS max_ms,
        sum(read_rows) AS rows_read, sum(read_bytes) AS bytes_read, sum(result_rows) AS rows_returned,
        max(memory_usage) AS max_memory_bytes, countIf(cpu_recorded) AS cpu_samples, sum(cpu_us) AS total_cpu_us,
        countIf(successful) AS latency_samples, quantileTDigestIf(0.95)(query_duration_ms, successful) AS p95,
        argMaxIf(example, (query_duration_ms, query_id, event_time_microseconds), successful) AS slowest,
        argMaxIf(example, (memory_usage, query_id, event_time_microseconds), successful) AS largest,
        toString(min(query_start_time_microseconds), 'UTC') AS first_started,
        toString(max(query_start_time_microseconds), 'UTC') AS last_started,
        argMax((substring(query, 1, {text_bytes:UInt32}), length(query) <= {text_bytes:UInt32}), (event_time_microseconds, query_id)) AS sample
    FROM requests
    GROUP BY normalized_query_hash
)
SELECT hostName() AS node, family, executions, failures, elapsed_ms, max_ms, rows_read, bytes_read, rows_returned,
    max_memory_bytes, cpu_samples, total_cpu_us, latency_samples, if(latency_samples > 0, p95, NULL) AS p95_ms,
    if(latency_samples > 0, arrayDistinct([slowest, largest]), []) AS examples,
    first_started, last_started, tupleElement(sample, 1) AS sample_sql, toUInt8(tupleElement(sample, 2)) AS sample_complete,
    sum(executions) OVER () AS population_executions, sum(elapsed_ms) OVER () AS population_elapsed_ms,
    count() OVER () AS population_families
FROM families
ORDER BY least(
    row_number() OVER (ORDER BY elapsed_ms DESC, family),
    row_number() OVER (ORDER BY if(cpu_samples = executions, toNullable(total_cpu_us), NULL) DESC NULLS LAST, elapsed_ms DESC, family),
    row_number() OVER (ORDER BY max_memory_bytes DESC, elapsed_ms DESC, family),
    row_number() OVER (ORDER BY bytes_read DESC, elapsed_ms DESC, family),
    row_number() OVER (ORDER BY p95_ms DESC NULLS LAST, elapsed_ms DESC, family)
), elapsed_ms DESC, family
LIMIT {row_limit:UInt32}
