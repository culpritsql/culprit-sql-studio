/* culprit */
SELECT hostName() AS node, query_id, initial_query_id, user, current_database,
    if(mapContains(ProfileEvents, 'UserTimeMicroseconds') OR mapContains(ProfileEvents, 'SystemTimeMicroseconds'),
       (ProfileEvents['UserTimeMicroseconds'] + ProfileEvents['SystemTimeMicroseconds']) / 1000., NULL) AS cpu_ms,
    elapsed, read_rows, read_bytes, written_rows, written_bytes, memory_usage,
    substring(query, 1, {text_bytes:UInt32}) AS sql_text, length(query) AS sql_bytes
FROM system.processes
WHERE current_database = currentDatabase() AND is_initial_query = 1 AND query_id != queryID()
    AND NOT match(query_id, {culprit_id_pattern:String}) AND NOT startsWith(query, '/* culprit */')
ORDER BY elapsed DESC, query_id
LIMIT {row_limit:UInt32}
