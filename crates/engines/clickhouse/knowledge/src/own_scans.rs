//! What the checks do with each saved capture of ClickHouse, for a scan that runs without a server.

use culprit_model::{Capability, Source as DeclaredSource, derived_diagnosis::EvidenceUse};
use culprit_protocol::{
    DatasetFields::*,
    saved_scan::{
        CaptureSubject, OnlyLive, RowUse, RowsBySource, SavedIndexReads, SavedScans, SavedSource, ScanAnswer, ScanUse,
        rows_by_source,
    },
};
use std::convert::Infallible;

use crate::{
    ClickhouseCheck,
    evidence::ClickhouseFact,
    reads::{DeclaredRead, RecipeKind, WorkloadLog, recipes, source_id::*},
};

/// A condition starts from these rows, or they stand beside one.
const HEALTH: RowUse = RowUse::Judged(&[ClickhouseCheck::ClickhouseHealth.name()]);

const DECIDED: &[(&str, RowUse)] = &[
    (CLICKHOUSE_ACTIVITY_MINUTES, HEALTH),
    (CLICKHOUSE_ASYNC_INSERTS, HEALTH),
    (CLICKHOUSE_DISK_SPACE, RowUse::Judged(&[ClickhouseCheck::DiskSpace.name()])),
    (CLICKHOUSE_DISTRIBUTED_REGRESSIONS, HEALTH),
    (CLICKHOUSE_DISTRIBUTION_QUEUE, HEALTH),
    (CLICKHOUSE_EXECUTION_PRESSURE, HEALTH),
    (CLICKHOUSE_FAILURES, HEALTH),
    (CLICKHOUSE_MERGES, HEALTH),
    (CLICKHOUSE_MUTATIONS, HEALTH),
    (CLICKHOUSE_NODE_MINUTES, HEALTH),
    (CLICKHOUSE_PARTS, HEALTH),
    (CLICKHOUSE_PART_MINUTES, HEALTH),
    (CLICKHOUSE_QUERY_FAMILIES, HEALTH),
    (CLICKHOUSE_REPLICAS, HEALTH),
    (CLICKHOUSE_REPLICATION_QUEUE, HEALTH),
    (CLICKHOUSE_VIEW_EVENTS, HEALTH),
    (CLICKHOUSE_WORKER_EXECUTIONS, HEALTH),
    (CLICKHOUSE_WORKER_POOL_WINDOW, HEALTH),
];

impl<Source: 'static, Row: 'static> SavedScans<Source, Row> for ClickhouseFact {
    type Recorded = Infallible;

    fn use_in_scan(source: SavedSource<Infallible>) -> ScanAnswer<Self, Source, Row> {
        match source {
            SavedSource::Activity => ScanUse::EvidenceOnly(EvidenceUse::Incidents),
            SavedSource::QueryHistory | SavedSource::ResourceHistory | SavedSource::DeadlockHistory => {
                ScanUse::NotCollected
            }
            SavedSource::Snapshot(dataset) => match dataset {
                Operational => ScanUse::Registered,
                CurrentRequestWork => ScanUse::EvidenceOnly(EvidenceUse::Incidents),
                StatementCounters
                | StatementDefinitions
                | Sequences
                | Cleanup
                | Replication
                | Settings
                | ReadableSecondaryRecovery
                | NativeFailures
                | Jobs
                | Tables
                | ForeignKeys
                | Columns
                | Statistics
                | Indexes
                | CheckConstraints
                | MaintenanceProgress
                | Objects
                | Triggers
                | Partitions
                | RetainedPlans => ScanUse::NotCollected,
                Native(dataset) => match dataset {},
            },
        }
    }

    fn use_for_a_server(source: SavedSource<Infallible>) -> Option<ScanAnswer<Self, Source, Row>> {
        // A node that waits for its worker pool, or runs out of processor time or memory, opens an incident. What the
        // checks look at comes with the captures of its databases.
        matches!(source, SavedSource::Snapshot(Operational)).then_some(ScanUse::EvidenceOnly(EvidenceUse::Incidents))
    }

    fn supplies(source: SavedSource<Infallible>) -> &'static [DeclaredSource] {
        match source {
            SavedSource::Snapshot(Operational) => &[WorkloadLog::READ.source],
            _ => &[],
        }
    }

    fn only_live(_: Capability) -> Option<OnlyLive> {
        None
    }

    fn index_reads() -> Option<SavedIndexReads> {
        None
    }

    fn rows(source: SavedSource<Infallible>, _: CaptureSubject) -> RowsBySource {
        let SavedSource::Snapshot(Operational) = source else { return RowsBySource::new() };
        let reads = recipes()
            .filter(|recipe| matches!(recipe.kind, RecipeKind::Operational | RecipeKind::NodeHealth))
            .flat_map(|recipe| recipe.reads());
        rows_by_source(reads.map(|read| read.source.name), DECIDED)
    }
}
