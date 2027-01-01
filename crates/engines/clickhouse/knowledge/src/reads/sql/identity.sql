/* culprit */
SELECT hostName() AS node, version() AS version, toString(serverUUID()) AS server_uuid, uptime() AS uptime_s, name AS database, toString(uuid) AS database_uuid,
    (SELECT toString(uuid) FROM system.tables WHERE database = 'system' AND name = 'processes') AS server_run,
    toString(now64(6, 'UTC'), 'UTC') AS observed_at, timezone() AS timezone
FROM system.databases WHERE name = currentDatabase()
