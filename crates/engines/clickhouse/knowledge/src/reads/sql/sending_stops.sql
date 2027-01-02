/* culprit */
WITH '(?:\\s|/[*](?:[^*/]|[*]+[^*/]|/+[^*/])*[*]+/|--[^\\n]*(?:\\n|$)|#[ !][^\\n]*(?:\\n|$))' AS blank,
    '(?:[0-9a-z_$]+|`[^`"\\\\]+`|"[^`"\\\\]+")' AS name_form,
    '(?: +ON +CLUSTER +(?:NAME|\\x27[^\\x27\\\\]+\\x27))?' AS on_cluster,
    concat('(?is)^ *SYSTEM +(STOP|START) +DISTRIBUTED +SENDS', on_cluster, '(?: +(?:(NAME) *[.] *)?(NAME))?', on_cluster, ' *(?:; *)*$') AS command_form,
    match(right(query, 48), {cut_text:String}) AS is_cut,
    extractGroups(if(is_cut, '', query), replaceAll(replaceAll(command_form, ' ', blank), 'NAME', name_form)) AS command,
    trim(BOTH '`"' FROM command[3]) AS of_table,
    if(empty(command[2]), current_database, trim(BOTH '`"' FROM command[2])) AS of_database,
    normalizeQueryKeepNames(concat(query, '\n end_of_text')) AS without_values,
    endsWith(without_values, ' end_of_text') AS is_read_to_its_end,
    substring(without_values, 1, length(without_values) - length(' end_of_text')) AS normalized,
    length(normalized) <= {text_bytes:UInt32} AND NOT is_cut AS is_whole,
    (if(empty(initial_user), user, initial_user), if(notEmpty(client_name), client_name, http_user_agent),
        if(notEmpty(client_hostname), client_hostname, toString(initial_address))) AS own,
    if(notEmpty(own.1), own, argMaxIf(own, event_time_microseconds, is_initial_query = 1) OVER (PARTITION BY initial_query_id)) AS sender
SELECT hostName() AS node, toUInt8(notEmpty(command)) AS is_read, of_table, toUInt8(upper(command[1]) = 'STOP') AS is_stop, query_id, toString(normalized_query_hash) AS family,
    toUnixTimestamp64Micro(query_start_time_microseconds) AS started_us, toUnixTimestamp64Micro(event_time_microseconds) AS ended_us,
    sender.1 AS by_user, sender.2 AS application, sender.3 AS host,
    if(notEmpty(command) AND is_read_to_its_end AND is_whole, normalized, '') AS statement, toUInt8(is_whole) AS statement_complete,
    toUInt8(is_read_to_its_end) AS statement_closed
FROM system.query_log
PREWHERE event_date >= toDate({since:DateTime64(6, 'UTC')}, timezone()) AND event_date <= toDate({until:DateTime64(6, 'UTC')}, timezone())
    AND event_time >= toDateTime({since:DateTime64(6, 'UTC')}) AND event_time <= toDateTime({until:DateTime64(6, 'UTC')})
    AND event_time_microseconds >= {since:DateTime64(6, 'UTC')} AND event_time_microseconds < {until:DateTime64(6, 'UTC')}
    AND type = 'QueryFinish' AND query_kind = 'System' AND query ILIKE '%DISTRIBUTED%SENDS%'
WHERE empty(command) OR of_table = '' OR of_database = currentDatabase()
ORDER BY event_time_microseconds DESC
LIMIT 1 BY of_table, is_read
LIMIT {row_limit:UInt32}
