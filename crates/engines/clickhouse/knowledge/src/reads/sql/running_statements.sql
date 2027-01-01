/* culprit */
WITH normalizeQueryKeepNames(concat(newest.1, '\n end_of_text')) AS without_values,
    endsWith(without_values, ' end_of_text') AS is_read_to_its_end,
    substring(without_values, 1, length(without_values) - length(' end_of_text')) AS normalized,
    length(normalized) <= {text_bytes:UInt32} AND NOT match(right(newest.1, 48), {cut_text:String}) AS is_whole
SELECT hostName() AS node, toString(hash) AS family, by_user, newest.2 AS application, newest.3 AS host, used_database, runs,
    threads_ms, new_parts, from_us, until_us, sum(threads_ms) OVER () AS all_threads_ms, sum(new_parts) OVER () AS all_new_parts,
    if(is_read_to_its_end AND is_whole, normalized, '') AS statement, toUInt8(is_whole) AS statement_complete,
    toUInt8(is_read_to_its_end) AS statement_closed
FROM (
    WITH toUnixTimestamp64Micro(now64(6, 'UTC')) AS now_us, toUInt64(elapsed * 1000000) AS ran_us,
        least(1., (now_us - toUnixTimestamp64Micro({since:DateTime64(6, 'UTC')})) / greatest(ran_us, 1)) AS share
    SELECT normalizedQueryHash(query) AS hash, if(empty(initial_user), user, initial_user) AS by_user,
        current_database AS used_database, count() AS runs,
        toUInt64(round(sum(greatest(ProfileEvents['RealTimeMicroseconds'], ran_us) * share) / 1000)) AS threads_ms,
        toUInt64(round(sum((ProfileEvents['InsertedWideParts'] + ProfileEvents['InsertedCompactParts']) * share))) AS new_parts,
        min(now_us - ran_us) AS from_us, max(now_us) AS until_us,
        argMin((query, if(notEmpty(client_name), client_name, http_user_agent),
            if(notEmpty(client_hostname), client_hostname, toString(initial_address))), elapsed) AS newest
    FROM system.processes
    WHERE query_id != queryID() AND NOT match(query_id, {culprit_id_pattern:String}) AND NOT startsWith(query, '/* culprit */')
    GROUP BY hash, by_user, used_database)
ORDER BY least(row_number() OVER (ORDER BY threads_ms DESC, hash, by_user, used_database),
    row_number() OVER (ORDER BY new_parts DESC, threads_ms DESC, hash, by_user, used_database)), threads_ms DESC, hash
LIMIT {row_limit:UInt32}
