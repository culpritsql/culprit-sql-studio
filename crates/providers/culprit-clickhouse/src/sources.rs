//! Coverage is reported per native table, including optional logs.
use culprit_core::{Capability, Source, key};
const fn source(name: &'static str) -> Source {
    Source { name, reads: key!("provider.clickhouse.detail"), delivers: &[] }
}
pub const TABLES: Source = Source {
    name: culprit_core::source_id::TABLES,
    reads: key!("provider.clickhouse.detail"),
    delivers: &[Capability::TableStats],
};
pub const COLUMNS: Source =
    Source { name: culprit_core::source_id::COLUMNS, reads: key!("provider.clickhouse.detail"), delivers: &[] };
pub const TIMELINE: Source = source("system.query_log.timeline");
pub const WORKLOAD: Source = Source {
    name: culprit_core::source_id::WORKLOAD,
    reads: key!("provider.clickhouse.history"),
    delivers: &[Capability::ClickHouseQueryLog],
};
pub const LIVE: Source =
    Source { name: "system.processes", reads: key!("provider.clickhouse.live"), delivers: &[Capability::Sessions] };
pub const VIEW_EVENTS: Source = source("system.query_views_log");
pub const WORKER_EXECUTIONS: Source = source("system.query_log.workers");
pub const EXECUTION_PRESSURE: Source = source(culprit_core::telemetry::CLICKHOUSE_PRESSURE_SOURCE);
pub const DISTRIBUTED_REGRESSIONS: Source = source("system.query_log.distributed-regressions");
pub const FAILURES: Source = source("system.query_log.exceptions");
pub const PARTS: Source = source("system.parts");
pub const MERGES: Source = source("system.merges");
pub const MUTATIONS: Source = source("system.mutations");
pub const REPLICAS: Source = source("system.replicas");
pub const REPLICATION_QUEUE: Source = source("system.replication_queue");
pub const DISTRIBUTION_QUEUE: Source = source("system.distribution_queue");
pub const EXECUTION: Source = source("system.query_log.execution");
pub const QUERY_METRICS: Source = source("system.query_metric_log");
pub const PLAN_COMPARISON: Source = source(culprit_core::telemetry::CLICKHOUSE_PLAN_COMPARISON_SOURCE);
pub const PART_RETENTION: Source = source(culprit_core::telemetry::CLICKHOUSE_PART_RETENTION_SOURCE);
pub const PART_HISTORY: Source = source("system.part_log");
pub const ASYNC_INSERTS: Source = source("system.asynchronous_insert_log");
pub const WORKER_POOL_WINDOW: Source = source(culprit_core::telemetry::CLICKHOUSE_WORKER_POOL_SOURCE);
pub const NODE_MINUTES: Source = source("system.asynchronous_metric_log");
pub const ACTIVITY_MINUTES: Source = source("system.metric_log");
pub const DISK_SPACE: Source = source("system.disks");
pub const PART_MINUTES: Source = source("system.part_log.minutes");
pub const ALL: &[Source] = &[
    TABLES,
    COLUMNS,
    WORKLOAD,
    TIMELINE,
    NODE_MINUTES,
    WORKER_POOL_WINDOW,
    ACTIVITY_MINUTES,
    DISK_SPACE,
    PART_MINUTES,
    LIVE,
    VIEW_EVENTS,
    WORKER_EXECUTIONS,
    DISTRIBUTED_REGRESSIONS,
    EXECUTION_PRESSURE,
    FAILURES,
    PARTS,
    MERGES,
    MUTATIONS,
    REPLICAS,
    REPLICATION_QUEUE,
    DISTRIBUTION_QUEUE,
    ASYNC_INSERTS,
    EXECUTION,
    QUERY_METRICS,
    PART_HISTORY,
    PART_RETENTION,
    PLAN_COMPARISON,
];
