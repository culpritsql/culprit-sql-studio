/* culprit */
SELECT hostName() AS node, currentDatabase() AS database, toUnixTimestamp64Micro(now64(6, 'UTC')) AS observed_us,
    name AS disk, free_space AS available_bytes, total_space AS total_bytes
FROM system.disks WHERE lower(toString(type)) = 'local' AND total_space > 0 AND free_space <= total_space
ORDER BY name LIMIT {row_limit:UInt32}
