/* culprit */
SELECT hostName() AS node, user, query_id, current_database AS database,
    toInt64(elapsed * 1000000) AS elapsed_us, toUnixTimestamp64Micro(now64(6)) - elapsed_us AS started_us, read_rows, read_bytes, written_rows, written_bytes,
    if(memory_usage >= 0, toNullable(toUInt64(memory_usage)), NULL) AS memory_bytes,
    if(mapContains(ProfileEvents, 'UserTimeMicroseconds') AND mapContains(ProfileEvents, 'SystemTimeMicroseconds'),
       ProfileEvents['UserTimeMicroseconds'] + ProfileEvents['SystemTimeMicroseconds'], NULL) AS cpu_us,
    if(mapContains(ProfileEvents, 'SleepFunctionMicroseconds'), ProfileEvents['SleepFunctionMicroseconds'], NULL) AS slept_us,
    upper(extract(query, '^(?i)\\s*(OPTIMIZE|BACKUP|CHECK)\\s')) AS maintenance,
    if(notEmpty(client_name), client_name, http_user_agent) AS application,
    if(notEmpty(client_hostname), client_hostname, toString(initial_address)) AS host,
    length(query) <= {text_bytes:UInt32} AS statement_complete, if(statement_complete, query, '') AS statement
FROM system.processes
WHERE is_initial_query = 1 AND current_database = currentDatabase() AND query_id != queryID()
    AND NOT match(query_id, {culprit_id_pattern:String}) AND NOT startsWith(query, '/* culprit */')
    AND ({focused:UInt8} = 0 OR query_id = {request:String})
ORDER BY elapsed DESC, query_id
LIMIT {row_limit:UInt32}
