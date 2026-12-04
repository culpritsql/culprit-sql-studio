/* culprit */
WITH toStartOfMinute({until:DateTime64(6, 'UTC')}) AS stop_minute,
    greatest(toStartOfMinute({since:DateTime64(6, 'UTC')} - INTERVAL 1 MICROSECOND) + INTERVAL 1 MINUTE, stop_minute - INTERVAL 60 MINUTE) AS start_minute
SELECT hostName() AS node, currentDatabase() AS database, toInt64(toUnixTimestamp(toStartOfMinute(event_time))) AS minute,
    table, countIf(event_type = 'NewPart') AS new_parts, countIf(event_type = 'MergeParts') AS merged_parts,
    sumIf(rows, event_type = 'NewPart') AS inserted_rows, sumIf(length(merged_from), event_type = 'MergeParts') AS merge_input_parts
FROM system.part_log
PREWHERE event_date BETWEEN toDate(start_minute, timezone()) AND toDate(stop_minute, timezone())
WHERE event_time >= start_minute AND event_time < stop_minute
    AND system.part_log.database = currentDatabase() AND event_type IN ('NewPart', 'MergeParts') AND error = 0
GROUP BY minute, table ORDER BY minute DESC, table LIMIT {row_limit:UInt32}
