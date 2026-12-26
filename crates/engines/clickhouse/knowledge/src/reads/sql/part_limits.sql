/* culprit */
WITH
    ['parts_to_delay_insert', 'parts_to_throw_insert', 'max_avg_part_size_for_too_many_parts'] AS names,
    (SELECT groupArray((table, partition_id, active_parts, bytes_on_disk)) FROM (
        SELECT table, partition_id, count() AS active_parts, sum(bytes_on_disk) AS bytes_on_disk
        FROM system.parts WHERE database = currentDatabase() AND active
        GROUP BY table, partition_id HAVING active_parts >= 50
        ORDER BY active_parts DESC, table, partition_id LIMIT {row_limit:UInt32})) AS crowded,
    (SELECT groupArray((name, value)) FROM system.merge_tree_settings WHERE has(names, name)) AS plain,
    (SELECT groupArray((name, value)) FROM system.replicated_merge_tree_settings WHERE has(names, name)) AS replicated,
    if(engine LIKE 'Replicated%', replicated, plain) AS of_server
SELECT hostName() AS node, database, toUnixTimestamp64Micro(now64(6, 'UTC')) AS observed_us, name AS table,
    partition.2 AS partition_id, partition.3 AS active_parts, partition.4 AS bytes_on_disk,
    toUInt64(coalesce(nullIf(extract(engine_full, '\\bparts_to_delay_insert = (\\d+)'), ''),
        arrayFirst(one -> one.1 = names[1], of_server).2)) AS slows_from,
    toUInt64(coalesce(nullIf(extract(engine_full, '\\bparts_to_throw_insert = (\\d+)'), ''),
        arrayFirst(one -> one.1 = names[2], of_server).2)) AS refuses_from,
    toUInt64(coalesce(nullIf(extract(engine_full, '\\bmax_avg_part_size_for_too_many_parts = (\\d+)'), ''),
        arrayFirst(one -> one.1 = names[3], of_server).2)) AS largest_average_bytes
FROM system.tables
ARRAY JOIN arrayFilter(one -> one.1 = name, crowded) AS partition
WHERE database = currentDatabase() AND name IN (SELECT arrayJoin(arrayMap(one -> one.1, crowded)))
ORDER BY active_parts DESC, table, partition_id
