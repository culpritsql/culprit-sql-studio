//! Explicit nonce-owned SQL Server actors for Engine native acceptance; no Collector dependency.
//! The existing page fixture retains the database, gate, worker handles and all failure cleanup.
pub use crate::activity::mars_census_fixture::{CensusArchive, MarsActorChild, run_mars_case};
pub use crate::activity::tempdb::{TaskSpaceReceipts, run_task_space_cost_matrix, with_task_space_fixture};
pub use crate::read::measurement::MeasurementReceipt;

/// Script rows at the native reader boundary of an isolated installed provider.
pub mod scripted {
    #[cfg(debug_assertions)]
    pub use crate::activity::page_targets::script_support as page_targets;
    pub use crate::columnstore_rowgroups::fixture as columnstore;
    pub use crate::full_text_populations::fixture as full_text;
    pub use crate::read::scripted_input::replace;
    pub use crate::table_memory::fixture as table_memory;
    pub use crate::telemetry::compilation_script as compilation;
    pub use crate::telemetry::{StreamReply, StreamScript, cache_script as cache, catalog_script as catalog};
    use culprit_mssql_knowledge::row::NativeRow;
    pub fn pool_member() -> NativeRow {
        crate::resources::pool::test_support::identity_row().into_native()
    }
    pub fn instance_metadata() -> NativeRow {
        crate::instance::test_support::metadata().into_native()
    }
    pub fn instance_epoch(ticks: i64) -> NativeRow {
        crate::instance::test_support::epoch(ticks).into_native()
    }
    pub fn database_context(edition: i64) -> NativeRow {
        crate::activity::database_context::fixture::row(edition).into_native()
    }
    pub fn instance_pressure() -> NativeRow {
        crate::resources::test_support::instance_pressure_row().into_native()
    }
    pub fn activity_metadata(session: i64) -> NativeRow {
        crate::activity::fixture_metadata::metadata(session).into_native()
    }
    pub fn activity_memory_columns() -> Vec<NativeRow> {
        crate::activity::memory::fields::columns().into_iter().map(crate::value::Rec::into_native).collect()
    }
    pub fn space_row() -> NativeRow {
        crate::operations::native::test_support::space_row().into_native()
    }
    pub fn temp_space_row() -> NativeRow {
        crate::operations::native::test_support::temp_space_row().into_native()
    }
    pub fn file_row() -> NativeRow {
        crate::operations::native::test_support::file_row().into_native()
    }
    pub fn memory_clerks_row() -> NativeRow {
        crate::test_support::archive_rows::memory_clerks_row().into_native()
    }
    pub fn schedulers_row() -> NativeRow {
        crate::test_support::archive_rows::schedulers_row().into_native()
    }
    pub fn schedulers_columns() -> Vec<NativeRow> {
        crate::schedulers::fixture_columns().into_iter().map(crate::value::Rec::into_native).collect()
    }
    pub fn compilation_row() -> NativeRow {
        crate::test_support::archive_rows::compilation_row().into_native()
    }
    pub fn demo_workload() -> culprit_mssql_knowledge::scan_workload::Workload {
        crate::workload::demo_workload()
    }
    pub fn record_read_error_metrics(
        sql: &str,
        error: ScriptError,
        unconfirmed: bool,
    ) -> culprit_read::ClientReadMetrics {
        let outcome = crate::read::ReadOutcome::NeedsAttention(error);
        let mut accounting = crate::read_metrics::requested(&outcome);
        accounting.failed = true;
        accounting.unconfirmed = unconfirmed;
        let recorder = crate::read_metrics::Metrics::with_grammar(crate::conn::standalone_owner().grammar());
        let id = recorder.begin(sql);
        recorder.finish(
            id.as_deref(),
            std::time::Duration::ZERO,
            &crate::read_metrics::Progress::default(),
            &accounting,
        );
        recorder.snapshot().unwrap()
    }

    pub use crate::read::ReadError as ScriptError;
    pub use crate::read::scripted::{ScanHandler, provider, provider_in_environment, scan_provider};
    pub use crate::read::scripted_input::{Call, traced::ReadTrace};
}

pub use crate::activity::page_targets::native_tests::ag_redo_blocking::{
    AG_REDO_STREAM_ROWS, AG_SECONDARY_READER_APP, AgRedoBlockingFixture, run_ag_redo_blocking_case,
    save_ag_redo_blocking_receipt,
};
pub use crate::activity::page_targets::native_tests::fixture::IndexWindow;
pub use crate::activity::page_targets::native_tests::output_retention::{
    OUTPUT_APPLICATION, OUTPUT_STREAM_ROWS, OUTPUT_WAITER_APPLICATION, OutputRetentionFixture,
    run_output_retention_case, save_output_retention_receipt,
};
pub use crate::activity::page_targets::native_tests::owned_page::{
    CompletedWorker, GATE_APP, HOLDER_INSERTS_PER_WORKER, OTHER_APP, PageFixture, VICTIM_APP, WRITER_APPLICATIONS,
    WRITERS_PER_PATTERN, run_page_case,
};
pub use crate::activity::page_targets::native_tests::parallel_operator_profile::{
    PARALLEL_APPLICATION, PARALLEL_MATCHING_ROWS, ParallelOperatorFixture, run_parallel_operator_case,
    save_parallel_operator_receipt,
};
pub use crate::activity::page_targets::native_tests::population_gate::GateControl;
pub use crate::activity::page_targets::native_tests::serial_input_profile::{
    APPLICATION, FIXTURE_DISPATCH_CAP, INPUT_ROWS, SerialInputFixture, SourceEndpoint, run_serial_tvp_case,
    save_native_observation, save_native_receipt,
};
pub use crate::activity::page_targets::native_tests::topology::{
    QUIET_QUERIES, TopologyMapping,
    reuse::{
        OriginalPageMapping, REBUILD_FIXTURE_DISPATCH_CAP, REBUILD_READER_QUERIES, REBUILD_TOTAL_QUERIES,
        RebuildReader, RebuildSettlement, RebuiltPageMapping,
    },
};
pub use crate::activity::page_targets::native_tests::worker_starvation_native::{
    WORKER_LOCK_WAITER_APP, WORKER_PARALLEL_APP, WorkerStarvationFixture, run_worker_starvation_case,
    save_worker_starvation_receipt,
};
pub use crate::activity::page_targets::native_tests::writers::workload::{CompletionCounts, Role as WriterRole};
pub use crate::conn::{configured_ca_extends_system_roots, parsed_tls_mode, parsed_tls_verification};
pub use crate::deadlocks::system_health::owned_fixture::{
    Fixture as SystemHealthFixture, run as run_system_health_fixture,
};
pub use crate::indexes::{RowgroupFixture, with_rowgroup_fixture};
pub use crate::jobs::native_tests::cdc::{Fixture as CdcFixture, PRIVATE_PAYLOAD};
pub use crate::tables::{FullTextFixture, TableRetentionLayout, run_full_text_catalog};

pub use crate::relational_inputs::native_tests::psp::{
    PspAcceptanceHost, PspPopulations, PspVariant, run_psp_acceptance,
};

pub use crate::activity::memory::native_tests::run_scalar_grant_archive;
pub use crate::relational_inputs::native_tests::scalar::grant_archive::{
    ScalarGrantArchive, ScalarGrantComparison, ScalarGrantPoint, ScalarGrantWait, scalar_grant_future_sizes,
};

pub use crate::telemetry::{CleanupActor, CleanupControlWork, CleanupFixture};
pub use crate::telemetry::{
    CompilationCostFixture, ReplicationQualificationHost, compilation_cost_fixture, pool_operational_fixture,
    readonly_history_fixture, run_replication_qualification,
};
pub use crate::test_support::AgentJob;
pub use crate::test_support::OwnedSourceFixture;
pub use crate::test_support::full_scan::FullScanFixture;
pub use crate::test_support::idle_census::{
    CensusInstance, INSTANCE_DISCOVERY_QUERIES, IdleClients, IdleIdentity, discover_instance,
};
pub use crate::test_support::owned_case::{finish_case, require_active, until_cancelled};
pub use crate::test_support::query_store_probes::seed_closed_interval;
#[cfg(debug_assertions)]
pub use crate::test_support::suspect_pages_scan;
pub use crate::test_support::{FileOracle, ReplicaWorkload, TableMemoryControl, with_replica_workload};
pub use crate::test_support::{SUSPECT_HISTORY_CONTROL_QUERIES, SuspectHistoryControl, SuspectHistorySettlement};
pub use crate::test_support::{receipt_directory, save_cost_receipt, shutdown_state};

/// Admit the nonce-owned database and build an independent reader for the test's reserved loopback port.
pub async fn refused_loopback_reader(
    reserved: &tokio::net::TcpStream,
    unused_credential: &str,
) -> culprit_model::Result<(crate::MssqlProvider, f64)> {
    let owned = crate::test_support::OwnedSourceFixture::open("culprit-refused-control-admission").await?;
    let address = reserved.local_addr().map_err(|_| crate::read::invalid_data())?;
    if !address.ip().is_loopback() || address.port() == 0 || address.port() == owned.port {
        return Err(crate::read::invalid_data());
    }
    let config =
        crate::test_support::config(address.port(), &owned.database, unused_credential, "culprit-refused-control");
    let provider = crate::MssqlProvider {
        endpoint_host: address.ip().to_string(),
        endpoint_port: address.port(),
        environment: culprit_model::Environment::Development,
        pool: std::sync::Arc::new(crate::Pool::new(config, None)),
    };
    Ok((provider, owned.admission_elapsed_ms))
}

/// Run the actual statement adapter against a fake TDS peer on loopback in a debug/test build.
pub fn loopback_statement_provider(port: u16) -> crate::MssqlProvider {
    let host = std::net::Ipv4Addr::LOCALHOST.to_string();
    let mut config = tiberius::Config::new();
    config.host(&host);
    config.port(port);
    config.encryption(tiberius::EncryptionLevel::NotSupported);
    config.authentication(tiberius::AuthMethod::sql_server("fixture", "fixture"));
    crate::MssqlProvider {
        endpoint_host: host,
        endpoint_port: port,
        environment: culprit_model::Environment::Development,
        pool: std::sync::Arc::new(crate::Pool::new(config, None)),
    }
}

pub use crate::relational_inputs::native_tests::{
    Actor as ScalarActor, RecordedRun, native_insights, native_runtime_pair, run_scalar_fixture,
    scalar::{
        ParameterValues,
        archive_control::{HeldBlocker, ScalarEdit, UsedStatistic, change_forcing, current_statistics, used_statistic},
        assert_context,
        probe::{CacheExpectation, IndexCoverage, Probe as ScalarProbe},
    },
    verify_scalar_actor_count,
};
