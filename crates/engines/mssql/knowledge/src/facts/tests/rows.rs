//! One valid row per kind of sample, and the same row after a value it can't be read without was lost.
use super::Fact;
use crate::{
    authority::fixture,
    columnstore_rowgroups::MssqlColumnstoreRowgroup,
    facts::MssqlFact,
    operations::{
        cdc::{MssqlCdcData, MssqlCdcObservation, MssqlCdcPermission, MssqlCdcStatus},
        change_feed::{MssqlChangeFeedAvailability, MssqlChangeFeedData, MssqlChangeFeedObservation},
        queues::{QueueKind, QueueSample},
        table_memory::MssqlTableMemory,
    },
    plan_cache::{
        grants::StatementGrantStatistics,
        runtime::{CachedStatementContext, CachedStatementIdentity},
    },
    query_store::compilation::{MssqlCompilationTimings, MssqlQueryCompilation},
    read_sources::{activity::TASK_SPACE, query_store::QUERY_COMPILATION},
    reads::DeclaredRead,
    request_work::{memory::ExecutionGrantState, task_space::NativeTaskSpace},
    resources::log_rates::ConfiguredLogRateLimits,
    test_support::{page_waits, request_memory},
};
use culprit_model::{
    Counter, MeasurementScope, NativeQueryIdentity, ResetMarker,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_mssql_portable::{
    PROFILE,
    plan::MssqlObjectIdentity,
    reports::{columnstore::MssqlColumnstoreTarget, task_space::TaskSpaceIdentity},
};
use serde::de::DeserializeOwned;

/// A row of the repository's saved captures.
fn saved<T: DeserializeOwned>(json: &str, path: &str) -> T {
    let mut value: serde_json::Value = serde_json::from_str(json).unwrap();
    serde_json::from_value(value.pointer_mut(path).unwrap().take()).unwrap()
}

macro_rules! capture {
    ($file:literal) => {
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../../../fixtures/", $file))
    };
}

pub(super) struct Row {
    /// The only read this sample can come from. `None` when its own read checks that.
    pub source: Option<&'static str>,
    pub fact: Fact,
    pub damaged: Fact,
}

fn row<T: Clone>(
    source: impl Into<Option<&'static str>>,
    fact: impl Fn(Box<T>) -> Fact,
    point: T,
    damage: impl FnOnce(&mut T),
) -> Row {
    let mut damaged = point.clone();
    damage(&mut damaged);
    Row { source: source.into(), fact: fact(Box::new(point)), damaged: fact(Box::new(damaged)) }
}

pub(super) fn table() -> MssqlObjectIdentity {
    MssqlObjectIdentity { database_id: 7, object_id: 100, created_without_offset: "2020-01-01T00:00:00.000".into() }
}

pub(super) fn columnstore() -> MssqlColumnstoreTarget {
    MssqlColumnstoreTarget {
        table: table(),
        index_id: 1,
        table_modified_without_offset: "2020-01-01T00:00:00.000".into(),
        partition_number: None,
    }
}

pub(super) fn task() -> NativeTaskSpace {
    NativeTaskSpace {
        source: TASK_SPACE.id.into(),
        observed_at: "2026-10-01T12:00:01Z".into(),
        task: TaskSpaceIdentity { session_id: "42".into(), request_id: "0".into(), execution_context_id: "1".into() },
        native_database_id: "2".into(),
        bytes_per_page: 8192,
        user_allocated_pages: Some(Counter::new(3)),
        user_deallocated_pages: Some(Counter::new(0)),
        internal_allocated_pages: Some(Counter::new(0)),
        internal_deallocated_pages: Some(Counter::new(0)),
        request: None,
        before_check: None,
        after_check: None,
        statement_identity: None,
        plan_identity: None,
    }
}

pub(super) fn queue(kind: QueueKind) -> QueueSample {
    QueueSample {
        kind,
        count: Counter::new(2),
        scope: MeasurementScope::Database,
        unattributed_count: Counter::new(0),
        unattributed_longest_wait_ms: None,
        longest_wait_ms: Some(Counter::new(1000)),
        minimum_wait_ms: 1000,
    }
}

pub(super) fn grants() -> StatementGrantStatistics {
    let statement = "SELECT payload FROM dbo.orders WHERE customer_id=9264";
    StatementGrantStatistics {
        context: CachedStatementContext {
            identity: CachedStatementIdentity {
                twin: 0,
                plan_handle: "0x0102".into(),
                sql_handle: "0x0304".into(),
                statement_start_bytes: 0,
                statement_end_bytes: -1,
                created_without_offset: "2020-01-01T10:00:00.0030000".into(),
                plan_generation: "1".into(),
            },
            database_id: 7,
            query_hash: Some("0x0123456789ABCDEF".into()),
            origin: culprit_model::workload::StatementOrigin::Application,
            monitoring_template_id: None,
            source_text_bytes: Some(Counter::new(statement.encode_utf16().count() as u64 * 2)),
            source_text_complete: true,
        },
        statement: DefinitionPayload::sql_with_grammar(statement, PROFILE.grammar()),
        available_columns: vec!["total_grant_kb".into(), "total_used_grant_kb".into()],
        executions: Some(Counter::new(40)),
        last_execution_without_offset: Some("2020-01-01T10:01:00.0070000".into()),
        total_grant_kibibytes: Some(Counter::new(4096)),
        total_used_kibibytes: Some(Counter::new(0)),
        last_grant_kibibytes: None,
        last_used_kibibytes: None,
        min_grant_kibibytes: None,
        min_used_kibibytes: None,
        max_grant_kibibytes: None,
        max_used_kibibytes: None,
        reset: ResetMarker::Unknown,
    }
}

pub(super) fn compilation() -> MssqlQueryCompilation {
    MssqlQueryCompilation {
        query_ids: culprit_protocol::QueryIdGeneration::InTarget,
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        origin: culprit_model::workload::StatementOrigin::Unknown,
        identity: NativeQueryIdentity {
            query_id: "3".into(),
            qualifiers: [
                ("context_settings_id".into(), "5".into()),
                ("object_id".into(), "0".into()),
                ("query_hash".into(), "0123456789ABCDEF".into()),
                ("initial_compile_at".into(), "2020-01-01T06:00:00.1533333Z".into()),
            ]
            .into(),
        },
        last_compile_at: "2020-01-01T06:01:00Z".into(),
        compilations: Counter::new(12),
        average_duration_us: 1500.5,
        timings: MssqlCompilationTimings::default(),
        memory: None,
        seconds_since_first_compile: 60,
        reset: ResetMarker::Unknown,
    }
}

fn suspect_pages() -> crate::suspect_pages::SuspectPageSample {
    let row = crate::suspect_pages::SuspectPageRow {
        database: "app".into(),
        native_database_id: 7,
        database_writable: Some(true),
        active_rows: Counter::new(1),
        retained_rows: Counter::new(3),
        table_is_full: false,
        page_verify: None,
        last_good_checkdb_without_offset: None,
        before_database: None,
        last_reported_time_without_offset: None,
        pages: Vec::new(),
    };
    crate::suspect_pages::sample(row, culprit_model::UtcInstant::parse("2026-10-01T12:00:01Z").unwrap()).unwrap()
}

pub(super) fn space() -> crate::resources::space::MssqlOperationalSpace {
    saved(capture!("storage.native.json"), "/space")
}

pub(super) fn all() -> Vec<Row> {
    let (context, _) = fixture::local();
    let observed_at = fixture::point(1).to_string();
    let grant = request_memory::observation("61", ExecutionGrantState::Granted);
    let queue = |kind: QueueKind| Row {
        source: Some(kind.source_id()),
        fact: Fact::Queue(queue(kind)),
        damaged: Fact::Queue(QueueSample { longest_wait_ms: Some(Counter::new(999)), ..queue(kind) }),
    };
    vec![
        row(crate::suspect_pages::SOURCE, MssqlFact::SuspectPages, suspect_pages().into(), |row| row.key.clear()),
        queue(QueueKind::MemoryGrants),
        queue(QueueKind::WorkerTasks),
        queue(QueueKind::CompilationRequests),
        row("current request memory", MssqlFact::ExecutionGrant, grant, |row| row.identity.id.clear()),
        row(page_waits::SOURCE, MssqlFact::PageWait, page_waits::observation(), |row| row.request.wait = None),
        row(page_waits::SOURCE, MssqlFact::PageWaitWriters, page_waits::writer().2, |row| row.focus_key.clear()),
        row(page_waits::SOURCE, MssqlFact::PageTaskHolders, page_waits::holder().2, |row| row.focus_key.clear()),
        row(TASK_SPACE.id, MssqlFact::TaskSpace, task(), |row| row.bytes_per_page = 0),
        row(
            crate::catalog::database_properties::DATABASE_PROPERTIES_SOURCE,
            MssqlFact::DatabaseProperties,
            saved(capture!("database-properties.native.json"), ""),
            |row: &mut crate::catalog::database_properties::DatabasePropertiesObservation| row.database.clear(),
        ),
        row(
            crate::resources::instance::INSTANCE_RESOURCES_SOURCE,
            MssqlFact::MssqlInstanceResources,
            saved(capture!("instance-resources.native.json"), ""),
            |row: &mut crate::resources::instance::MssqlInstanceResourceObservation| row.observed_at.clear(),
        ),
        row(
            crate::resources::hyperscale_log_components::HYPERSCALE_LOG_COMPONENTS_SOURCE,
            MssqlFact::HyperscaleLogComponent,
            saved(capture!("retained/hyperscale_log_component.json"), ""),
            |row: &mut crate::resources::hyperscale_log_components::HyperscaleLogComponent| {
                row.catchup_distance_bytes = Counter::new(u64::MAX)
            },
        ),
        row(
            crate::pressure_checks::allocation::FILE_CAPACITY_SOURCE,
            MssqlFact::MssqlDatabaseFile,
            saved(capture!("storage.native.json"), "/file"),
            |row: &mut crate::resources::files::MssqlDatabaseFile| row.database.clear(),
        ),
        row(
            crate::read_sources::resources::FILE_LATENCY.id,
            MssqlFact::FileIo,
            saved(capture!("retained/file_io_row.json"), "/data/body/data/fact/data"),
            |row: &mut culprit_model::resources::FileIoCounters| row.file_id.clear(),
        ),
        row(
            crate::backup_history::SOURCE,
            MssqlFact::MssqlBackupHistory,
            saved(capture!("retained/backup_history.json"), "/1/0/data/body/data/fact/data"),
            |row: &mut crate::backup_history::MssqlBackupHistoryObservation| row.observed_at.clear(),
        ),
        row(
            crate::resources::log_rates::CONFIGURED_LOG_RATES_SOURCE,
            MssqlFact::ConfiguredLogRateLimits,
            ConfiguredLogRateLimits {
                observed_at: Some(culprit_protocol::canonical_time("2020-01-01T12:00:00Z").unwrap()),
                database_id: "7".into(),
                database_incarnation: "original-logical-guid".into(),
                workload_group_id: Some("12".into()),
                workload_group_bytes_per_second: Some(Counter::new(1024)),
                resource_pool_bytes_per_second: Some(Counter::new(0)),
                instance_bytes_per_second: None,
            },
            |row| row.workload_group_bytes_per_second = Some(Counter::new(u64::MAX)),
        ),
        row(
            crate::operations::table_memory::MSSQL_TABLE_MEMORY_SOURCE,
            MssqlFact::MssqlTableMemory,
            MssqlTableMemory {
                table: table(),
                observed_at: observed_at.clone(),
                allocated_table_kibibytes: Some(Counter::new(8)),
                used_table_kibibytes: Some(Counter::new(0)),
                allocated_indexes_kibibytes: None,
                used_indexes_kibibytes: Some(Counter::new(4)),
            },
            |row| row.table.object_id = 0,
        ),
        row(
            crate::columnstore_rowgroups::SOURCE,
            MssqlFact::MssqlColumnstoreRowgroup,
            MssqlColumnstoreRowgroup {
                context: context.clone(),
                target: columnstore(),
                observed_at: observed_at.clone(),
                partition_number: 1,
                row_group_id: 0,
                index_type: 5,
                delta_store_hobt_id: Some("9007199254740993".into()),
                state: 3,
                total_rows: Some(Counter::new(2)),
                deleted_rows: Some(Counter::new(0)),
                size_bytes: Some(Counter::new(4096)),
            },
            |row| row.index_type = 1,
        ),
        row(
            crate::operations::cdc::MSSQL_CDC_STATUS_SOURCE,
            MssqlFact::MssqlCdc,
            MssqlCdcObservation {
                context: context.clone(),
                database_id: 7,
                observed_at: observed_at.clone(),
                position: 1,
                reset: ResetMarker::Unknown,
                data: MssqlCdcData::Status(MssqlCdcStatus {
                    native_major: 16,
                    native_edition: 3,
                    enabled: Some(true),
                    permission: MssqlCdcPermission::ViewDatabasePerformanceState,
                    has_permission: Some(true),
                    scan_layout_available: true,
                    error_layout_available: true,
                }),
            },
            |row| row.position = 2,
        ),
        {
            let feed = MssqlChangeFeedObservation {
                context,
                database_id: 7,
                observed_at,
                position: 1,
                reset: ResetMarker::Unknown,
                data: MssqlChangeFeedData::Availability(MssqlChangeFeedAvailability {
                    native_major: 16,
                    native_edition: 3,
                    has_database_state: Some(true),
                    has_database_performance_state: Some(false),
                    scan_layout_available: true,
                    error_layout_available: true,
                }),
            };
            row(feed.source(), MssqlFact::MssqlChangeFeed, feed, |row| row.position = 2)
        },
        row(DeclaredRead::StatementGrants.source(), MssqlFact::MssqlStatementGrants, grants(), |row| {
            row.context.identity.plan_handle = "".into()
        }),
        row(QUERY_COMPILATION.id, MssqlFact::MssqlQueryCompilation, compilation(), |row| {
            row.average_duration_us = f64::NAN
        }),
    ]
}
