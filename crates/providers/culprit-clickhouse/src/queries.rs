//! Source statements use ClickHouse typed parameters. Values never become SQL syntax.
pub(crate) const NODE_MINUTES: &str = include_str!("sql/node_minutes.sql");
pub(crate) const WORKER_POOL_WINDOW: &str = include_str!("sql/worker_pool_window.sql");
pub(crate) const ACTIVITY_MINUTES: &str = include_str!("sql/activity_minutes.sql");
pub(crate) const DISK_SPACE: &str = include_str!("sql/disk_space.sql");
pub(crate) const PART_MINUTES: &str = include_str!("sql/part_minutes.sql");
pub(crate) const IDENTITY: &str = include_str!("sql/identity.sql");
pub(crate) const TIMELINE: &str = include_str!("sql/timeline.sql");
pub(crate) const WORKLOAD: &str = include_str!("sql/workload.sql");
pub(crate) const VIEW_EVENTS: &str = include_str!("sql/view_events.sql");
pub(crate) const WORKER_EXECUTIONS: &str = include_str!("sql/worker_executions.sql");
pub(crate) const QUERY_SAMPLES: &str = include_str!("sql/query_samples.sql");
pub(crate) const EXECUTION_PRESSURE: &str = include_str!("sql/execution_pressure.sql");
pub(crate) const DISTRIBUTED_REGRESSIONS: &str = include_str!("sql/distributed_regressions.sql");
pub(crate) const LIVE: &str = include_str!("sql/live.sql");
pub(crate) const FAILURES: &str = include_str!("sql/failures.sql");
pub(crate) const ACTIVE_PARTS: &str = include_str!("sql/active_parts.sql");
pub(crate) const MERGES: &str = include_str!("sql/merges.sql");
pub(crate) const MUTATIONS: &str = include_str!("sql/mutations.sql");
pub(crate) const REPLICAS: &str = include_str!("sql/replicas.sql");
pub(crate) const REPLICATION_QUEUE: &str = include_str!("sql/replication_queue.sql");
pub(crate) const ASYNC_INSERTS: &str = include_str!("sql/async_inserts.sql");
pub(crate) const EXECUTION: &str = include_str!("sql/execution.sql");
pub(crate) const PART_RETENTION: &str = include_str!("sql/part_retention.sql");
pub(crate) const PART_HISTORY: &str = include_str!("sql/part_history.sql");
pub(crate) const TABLES: &str = include_str!("sql/tables.sql");
pub(crate) const COLUMNS: &str = include_str!("sql/columns.sql");
pub(crate) const DISTRIBUTION_QUEUE: &str = include_str!("sql/distribution_queue.sql");

pub(crate) fn profile_events() -> (&'static str, String) {
    ("profile_events", culprit_core::telemetry::clickhouse_profile_events().collect::<Vec<_>>().join(","))
}

pub(crate) fn execution_pressure_parameters() -> crate::client::Parameters {
    use culprit_core::telemetry::{
        CLICKHOUSE_PRESSURE_WINDOW_MINUTES, ClickHousePressureEvent, MIN_PRESSURE_EXECUTION_MS,
    };
    let events = ClickHousePressureEvent::ALL;
    vec![
        ("pressure_events", events.iter().map(|event| event.native_name()).collect::<Vec<_>>().join(",")),
        ("pressure_minima", events.iter().map(|event| event.minimum().to_string()).collect::<Vec<_>>().join(",")),
        ("min_duration_ms", MIN_PRESSURE_EXECUTION_MS.to_string()),
        ("window_minutes", CLICKHOUSE_PRESSURE_WINDOW_MINUTES.to_string()),
    ]
}
