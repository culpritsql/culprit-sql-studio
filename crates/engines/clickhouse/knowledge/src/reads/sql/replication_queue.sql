/* culprit */
SELECT * EXCEPT (create_time, place)
FROM (
    SELECT create_time, row_number() OVER (PARTITION BY table, replica_name ORDER BY create_time, node_name) AS place,
        hostName() AS node, database, table, replica_name, source_replica, node_name, type, num_tries, num_postponed,
        toUnixTimestamp(create_time) AS created_seconds, toUnixTimestamp(last_attempt_time) AS attempted_seconds,
        notEmpty(last_exception) AS has_exception,
        multiIf(empty(postpone_reason), NULL,
            position(postpone_reason, 'exponential backoff policy') > 0, 'retry-backoff',
            endsWith(postpone_reason, 'is being processed).') OR position(postpone_reason, 'for the same part (') > 0
                OR position(postpone_reason, 'is not disjoint with part') > 0, 'conflicting-part',
            endsWith(postpone_reason, 'merges and mutations are cancelled now.'), 'merges-paused',
            endsWith(postpone_reason, 'is not fetched yet') OR endsWith(postpone_reason, 'is not committed yet'), 'dependency',
            'other') AS postpone_reason
    FROM system.replication_queue
    WHERE database = currentDatabase()
)
WHERE num_tries > 0 OR num_postponed > 0 OR place = 1
ORDER BY has_exception DESC, create_time, table, replica_name, node_name
LIMIT {row_limit:UInt32}
