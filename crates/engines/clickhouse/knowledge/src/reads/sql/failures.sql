/* culprit */
WITH (
    SELECT (groupArray(run), groupArray((failures, runs)), any(kinds), any(enough_kinds)) FROM (
        SELECT run, failures, runs, countIf(place = 1) OVER () AS kinds, countIf(place = 1 AND enough) OVER () AS enough_kinds FROM (
            SELECT cityHash64(query_id, event_time_microseconds) AS run, kind, code, failures, runs, enough,
                row_number() OVER (PARTITION BY kind, code ORDER BY event_time_microseconds DESC, run) AS place
            FROM system.query_log
            INNER JOIN (
                SELECT kind, code, failures, runs,
                    failures >= {least_failures:UInt64} AND failures * 1000 >= runs * {per_thousand:UInt64} AS enough
                FROM (
                    SELECT normalized_query_hash AS kind, exception_code AS code, countIf(type != 'QueryFinish') AS failures,
                        sum(count()) OVER (PARTITION BY kind) AS runs
                    FROM system.query_log
                    PREWHERE event_date >= toDate({since:DateTime64(6, 'UTC')}, timezone()) AND event_date <= toDate({until:DateTime64(6, 'UTC')}, timezone())
                        AND event_time >= toDateTime({since:DateTime64(6, 'UTC')}) AND event_time <= toDateTime({until:DateTime64(6, 'UTC')})
                        AND event_time_microseconds >= {since:DateTime64(6, 'UTC')} AND event_time_microseconds < {until:DateTime64(6, 'UTC')}
                        AND type != 'QueryStart' AND is_initial_query = 1
                    WHERE has(databases, currentDatabase()) AND length(databases) = 1 + has(databases, '_table_function')
                    GROUP BY kind, code)
                WHERE failures > 0) AS counted
            ON normalized_query_hash = kind AND exception_code = code
            PREWHERE event_date >= toDate({since:DateTime64(6, 'UTC')}, timezone()) AND event_date <= toDate({until:DateTime64(6, 'UTC')}, timezone())
                AND event_time >= toDateTime({since:DateTime64(6, 'UTC')}) AND event_time <= toDateTime({until:DateTime64(6, 'UTC')})
                AND event_time_microseconds >= {since:DateTime64(6, 'UTC')} AND event_time_microseconds < {until:DateTime64(6, 'UTC')}
                AND type IN ('ExceptionWhileProcessing', 'ExceptionBeforeStart') AND is_initial_query = 1
            WHERE has(databases, currentDatabase()) AND length(databases) = 1 + has(databases, '_table_function') AND NOT match(query_id, {culprit_id_pattern:String}) AND NOT startsWith(query, '/* culprit */'))
        ORDER BY place, enough DESC, failures DESC, kind, code
        LIMIT {row_limit:UInt32})) AS picked,
    indexOf(picked.1, cityHash64(query_id, event_time_microseconds)) AS nth
SELECT hostName() AS node, currentDatabase() AS database, query_id, initial_query_id, toString(normalized_query_hash) AS family,
    toUnixTimestamp64Micro(query_start_time_microseconds) AS started_us,
    toUnixTimestamp64Micro(event_time_microseconds) AS ended_us,
    toString(type) AS outcome, exception_code, errorCodeToName(exception_code) AS exception_name,
    query_duration_ms, read_rows, read_bytes, written_rows, written_bytes, memory_usage,
    arraySlice(system.query_log.tables, 1, 32) AS tables, length(system.query_log.tables) AS total_tables,
    CAST(picked.2[nth], 'Tuple(failures UInt64, runs UInt64)') AS counted,
    picked.3 AS kinds, picked.4 AS enough_kinds,
    mapFilter((k, v) -> has(splitByChar(',', {profile_events:String}), k), ProfileEvents) AS profile
FROM system.query_log
PREWHERE event_date >= toDate({since:DateTime64(6, 'UTC')}, timezone()) AND event_date <= toDate({until:DateTime64(6, 'UTC')}, timezone())
    AND event_time >= toDateTime({since:DateTime64(6, 'UTC')}) AND event_time <= toDateTime({until:DateTime64(6, 'UTC')})
    AND event_time_microseconds >= {since:DateTime64(6, 'UTC')} AND event_time_microseconds < {until:DateTime64(6, 'UTC')}
    AND type IN ('ExceptionWhileProcessing', 'ExceptionBeforeStart') AND is_initial_query = 1
    AND nth > 0
ORDER BY nth
