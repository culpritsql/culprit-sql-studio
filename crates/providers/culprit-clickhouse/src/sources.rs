//! Coverage is reported per native table, including optional logs.
use culprit_core::{Capability, Source, key, source_id, telemetry};

const fn source(name: &'static str, reads: &'static str) -> Source {
    Source { name, reads, delivers: &[] }
}

pub const TABLES: Source = Source {
    name: source_id::TABLES,
    reads: key!("provider.clickhouse.source.tables"),
    delivers: &[Capability::TableStats],
};
pub const COLUMNS: Source = source(source_id::COLUMNS, key!("provider.clickhouse.source.columns"));
pub const TIMELINE: Source = source(source_id::CLICKHOUSE_TIMELINE, key!("provider.clickhouse.source.timeline"));
pub const WORKLOAD: Source = Source {
    name: source_id::WORKLOAD,
    reads: key!("provider.clickhouse.history"),
    delivers: &[Capability::ClickHouseQueryLog],
};
pub const LIVE: Source = Source {
    name: source_id::CLICKHOUSE_LIVE,
    reads: key!("provider.clickhouse.live"),
    delivers: &[Capability::Sessions],
};
pub const VIEW_EVENTS: Source =
    source(source_id::CLICKHOUSE_VIEW_EVENTS, key!("provider.clickhouse.source.view_events"));
pub const WORKER_EXECUTIONS: Source =
    source(source_id::CLICKHOUSE_WORKER_EXECUTIONS, key!("provider.clickhouse.source.worker_executions"));
pub const EXECUTION_PRESSURE: Source =
    source(telemetry::CLICKHOUSE_PRESSURE_SOURCE, key!("provider.clickhouse.source.execution_pressure"));
pub const DISTRIBUTED_REGRESSIONS: Source =
    source(source_id::CLICKHOUSE_DISTRIBUTED_REGRESSIONS, key!("provider.clickhouse.source.distributed_regressions"));
pub const FAILURES: Source = source(source_id::CLICKHOUSE_FAILURES, key!("provider.clickhouse.source.failures"));
pub const PARTS: Source = source(source_id::CLICKHOUSE_PARTS, key!("provider.clickhouse.source.parts"));
pub const MERGES: Source = source(source_id::CLICKHOUSE_MERGES, key!("provider.clickhouse.source.merges"));
pub const MUTATIONS: Source = source(source_id::CLICKHOUSE_MUTATIONS, key!("provider.clickhouse.source.mutations"));
pub const REPLICAS: Source = source(source_id::CLICKHOUSE_REPLICAS, key!("provider.clickhouse.source.replicas"));
pub const REPLICATION_QUEUE: Source =
    source(source_id::CLICKHOUSE_REPLICATION_QUEUE, key!("provider.clickhouse.source.replication_queue"));
pub const DISTRIBUTION_QUEUE: Source =
    source(source_id::CLICKHOUSE_DISTRIBUTION_QUEUE, key!("provider.clickhouse.source.distribution_queue"));
pub const EXECUTION: Source = source(source_id::CLICKHOUSE_EXECUTION, key!("provider.clickhouse.source.execution"));
pub const QUERY_METRICS: Source =
    source(source_id::CLICKHOUSE_QUERY_METRICS, key!("provider.clickhouse.source.query_metrics"));
pub const PLAN_COMPARISON: Source =
    source(telemetry::CLICKHOUSE_PLAN_COMPARISON_SOURCE, key!("provider.clickhouse.source.plan_comparison"));
pub const PART_RETENTION: Source =
    source(telemetry::CLICKHOUSE_PART_RETENTION_SOURCE, key!("provider.clickhouse.source.part_retention"));
pub const PART_HISTORY: Source =
    source(source_id::CLICKHOUSE_PART_HISTORY, key!("provider.clickhouse.source.part_history"));
pub const ASYNC_INSERTS: Source =
    source(source_id::CLICKHOUSE_ASYNC_INSERTS, key!("provider.clickhouse.source.async_inserts"));
pub const WORKER_POOL_WINDOW: Source =
    source(telemetry::CLICKHOUSE_WORKER_POOL_SOURCE, key!("provider.clickhouse.source.worker_pool_window"));
pub const NODE_MINUTES: Source =
    source(source_id::CLICKHOUSE_NODE_MINUTES, key!("provider.clickhouse.source.node_minutes"));
pub const ACTIVITY_MINUTES: Source =
    source(source_id::CLICKHOUSE_ACTIVITY_MINUTES, key!("provider.clickhouse.source.activity_minutes"));
pub const DISK_SPACE: Source = source(source_id::CLICKHOUSE_DISK_SPACE, key!("provider.clickhouse.source.disk_space"));
pub const PART_MINUTES: Source =
    source(source_id::CLICKHOUSE_PART_MINUTES, key!("provider.clickhouse.source.part_minutes"));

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

#[cfg(test)]
mod archive_sources_tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn archive_sources_match_provider_coverage() {
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&culprit_core::engine_ids::CLICKHOUSE).unwrap();
        let declared =
            culprit_core::native_spec(owner).archive_placeholder_sources().iter().copied().collect::<BTreeSet<_>>();
        let mut expected = ALL.iter().map(|source| source.name).collect::<BTreeSet<_>>();
        // Timeline and node telemetry carry their own retained coverage. The
        // generic replay supplies placeholders only for the shared scan descriptors.
        let dedicated = [
            TIMELINE.name,
            NODE_MINUTES.name,
            WORKER_POOL_WINDOW.name,
            ACTIVITY_MINUTES.name,
            DISK_SPACE.name,
            PART_MINUTES.name,
            LIVE.name,
            VIEW_EVENTS.name,
            WORKER_EXECUTIONS.name,
            DISTRIBUTED_REGRESSIONS.name,
            EXECUTION_PRESSURE.name,
            FAILURES.name,
            PARTS.name,
            MERGES.name,
            MUTATIONS.name,
            REPLICAS.name,
            REPLICATION_QUEUE.name,
            DISTRIBUTION_QUEUE.name,
            ASYNC_INSERTS.name,
            EXECUTION.name,
            QUERY_METRICS.name,
            PART_HISTORY.name,
            PART_RETENTION.name,
            PLAN_COMPARISON.name,
        ];
        expected.retain(|source| !dedicated.contains(source));
        expected.extend(culprit_core::source_id::ARCHIVE_FRAMEWORK_SOURCES);
        assert_eq!(declared, expected);
    }
}
