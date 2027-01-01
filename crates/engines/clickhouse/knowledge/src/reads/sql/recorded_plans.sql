/* culprit */
WITH toJSONString(query_plan) AS native_plan
SELECT query_id, toUnixTimestamp64Micro(query_start_time_microseconds) AS started_us,
    toUnixTimestamp64Micro(event_time_microseconds) AS ended_us,
    length(native_plan) AS plan_bytes, if(plan_bytes <= {max_bytes:UInt32}, native_plan, '') AS payload
FROM system.query_log
PREWHERE event_date BETWEEN toDate({from:DateTime64(6, 'UTC')}, timezone()) AND toDate({until:DateTime64(6, 'UTC')}, timezone())
    AND event_time >= toDateTime({from:DateTime64(6, 'UTC')}) AND event_time <= toDateTime({until:DateTime64(6, 'UTC')})
    AND event_time_microseconds BETWEEN {from:DateTime64(6, 'UTC')} AND {until:DateTime64(6, 'UTC')}
    AND (query_id, query_start_time_microseconds, event_time_microseconds) IN
        (({first_id:String}, {first_start:DateTime64(6, 'UTC')}, {first_end:DateTime64(6, 'UTC')}),
         ({second_id:String}, {second_start:DateTime64(6, 'UTC')}, {second_end:DateTime64(6, 'UTC')}))
WHERE normalized_query_hash = {family:UInt64} AND hostName() = {node:String}
    AND toString(serverUUID()) = {server:String} AND has(databases, currentDatabase()) AND length(databases) = 1 + has(databases, '_table_function')
    AND is_initial_query = 1 AND type = 'QueryFinish' AND exception_code = 0
    AND NOT match(query_id, {culprit_id_pattern:String}) AND NOT startsWith(query, '/* culprit */')
LIMIT 3
