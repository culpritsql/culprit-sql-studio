/* culprit */
SELECT hostName() AS node, database, table, name AS part_name, bytes_on_disk,
    toUnixTimestamp(last_removal_attempt_time) AS attempted_s,
    toUnixTimestamp64Micro(now64(6, 'UTC')) AS observed_us,
    removal_state
FROM system.parts
WHERE database = currentDatabase() AND table = {table:String} AND hostName() = {node:String}
    AND active = 0 AND last_removal_attempt_time > toDateTime(0)
LIMIT {row_limit:UInt32}
