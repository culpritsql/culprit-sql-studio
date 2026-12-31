/* culprit */
WITH normalizeQueryKeepNames(concat(query, '\n end_of_text')) AS without_values,
    endsWith(without_values, ' end_of_text') AS is_read_to_its_end,
    substring(without_values, 1, length(without_values) - length(' end_of_text')) AS normalized,
    length(normalized) <= {text_bytes:UInt32} AND NOT match(right(query, 48), {cut_text:String}) AS is_whole
SELECT hostName() AS node, query_id, initial_query_id, toString(type) AS outcome,
    toString(normalized_query_hash) AS family, toUnixTimestamp64Micro(query_start_time_microseconds) AS started_us,
    toUnixTimestamp64Micro(event_time_microseconds) AS ended_us, query_duration_ms,
    read_rows, read_bytes, written_rows, written_bytes, result_rows, memory_usage, exception_code, errorCodeToName(exception_code) AS exception_name,
    if(notEmpty(log_comment) AND has(splitByChar(',', {endpoint_labels:String}), log_comment), log_comment, NULL) AS endpoint,
    arraySlice(tables,1,32) AS tables, mapFilter((k, v) -> has(splitByChar(',', {profile_events:String}), k), ProfileEvents) AS profile,
    user, if(notEmpty(client_name), client_name, http_user_agent) AS application,
    if(notEmpty(client_hostname), client_hostname, toString(address)) AS host,
    if(is_read_to_its_end AND is_whole, normalized, '') AS statement, toUInt8(is_whole) AS statement_complete,
    toUInt8(is_read_to_its_end) AS statement_closed
FROM system.query_log
PREWHERE event_date >= toDate({ended_from:DateTime64(6, 'UTC')}, timezone()) AND event_date <= toDate({ended_until:DateTime64(6, 'UTC')}, timezone())
    AND event_time >= toDateTime({ended_from:DateTime64(6, 'UTC')}) AND event_time <= toDateTime({ended_until:DateTime64(6, 'UTC')})
    AND query_id = {query_id:String}
WHERE hostName() = {node:String}
    AND query_start_time_microseconds >= {started_from:DateTime64(6, 'UTC')} AND query_start_time_microseconds <= {started_until:DateTime64(6, 'UTC')}
    AND event_time_microseconds >= {ended_from:DateTime64(6, 'UTC')} AND event_time_microseconds <= {ended_until:DateTime64(6, 'UTC')}
    AND is_initial_query = 1 AND has(databases, currentDatabase())
    AND type IN ('QueryFinish', 'ExceptionWhileProcessing', 'ExceptionBeforeStart') AND NOT match(query_id, {culprit_id_pattern:String}) AND NOT startsWith(query, '/* culprit */')
LIMIT 2
