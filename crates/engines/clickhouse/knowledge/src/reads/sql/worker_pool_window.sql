/* culprit */
WITH toStartOfMinute({until:DateTime64(6,'UTC')}) AS stop,
     stop - toIntervalMinute({minutes:UInt8}) AS start
SELECT toInt64(toUnixTimestamp(toStartOfMinute(at))) AS minute, sum(queued_us) AS wait_us,
    sum(jobs) AS scheduled_jobs, count() AS intervals
FROM (
    SELECT event_time_microseconds AS at, ProfileEvent_GlobalThreadPoolJobWaitTimeMicroseconds AS queued_us,
        ProfileEvent_GlobalThreadPoolJobs AS jobs,
        lagInFrame(at, 1, at) OVER (ORDER BY at ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) AS previous_at
    FROM system.metric_log
    PREWHERE event_date BETWEEN toDate(start, timezone()) AND toDate(stop, timezone())
        AND event_time >= start AND event_time < stop
    WHERE hostName() = {node:String} AND toString(serverUUID()) = {server:String}
)
WHERE previous_at < at AND toStartOfMinute(previous_at) = toStartOfMinute(at)
GROUP BY minute ORDER BY minute LIMIT {minutes:UInt8}
