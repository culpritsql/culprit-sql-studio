//! Explicit nonce-owned SQL Server actors for Engine native acceptance; no Collector dependency.
//! The existing page fixture retains the database, gate, worker handles and all failure cleanup.
pub use crate::activity::mars_census_fixture::{CensusArchive, MarsActorChild, run_mars_case};
pub use crate::activity::tempdb::{TaskSpaceReceipts, run_task_space_cost_matrix, with_task_space_fixture};
use crate::{
    conn::{SessionKind, map_error, query_one},
    test_support::{OwnedSourceFixture, batch, connect},
};
use culprit_mssql_knowledge::{row::NativeRow, sql_parameter::SqlParameter};

/// One statement through the collector's own reader, which writes its session down first.
pub async fn read(provider: &crate::MssqlProvider, sql: &str) -> culprit_model::Result<()> {
    let mut reader =
        crate::read::ReadSession::new(provider.pool.clone(), culprit_protocol::CollectionBudget::default());
    let result = reader.query(sql, vec![], 1).await.map(drop).map_err(crate::read::ReadError::into_error);
    culprit_protocol::confirm_shutdown(reader.close().await, result)
}

/// One statement of a read, sent as that read sends it. The answer has the rows of each result.
pub async fn ask(
    provider: &crate::MssqlProvider,
    sent: &scripted::recorded::Sent,
) -> culprit_model::Result<Vec<Vec<NativeRow>>> {
    let mut reader = patient_reader(provider);
    let parameters = sent.parameters.clone();
    let result = match sent.row_limits.as_slice() {
        [rows] => reader.query(&sent.sql, parameters, *rows).await.map(|rows| vec![rows]),
        results => reader.query_results(&sent.sql, parameters, results).await,
    };
    culprit_protocol::confirm_shutdown(reader.close().await, result.map_err(crate::read::ReadError::into_error))
}

/// The row that each of these statements about the database answers, all on one connection.
pub async fn on_one_connection(
    provider: &crate::MssqlProvider,
    statements: &[String],
) -> culprit_model::Result<Vec<NativeRow>> {
    let mut reader = patient_reader(provider);
    let asked = async {
        let mut rows = Vec::new();
        for sql in statements {
            let answer = reader.query(sql, vec![SqlParameter::Integer(1)], 1).await;
            let answer = answer.map_err(crate::read::ReadError::into_error)?;
            rows.push(culprit_mssql_knowledge::row::only(&answer)?.clone());
        }
        Ok(rows)
    }
    .await;
    culprit_protocol::confirm_shutdown(reader.close().await, asked)
}

/// What the server has against the text of a statement, without running it. It names only the first fault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub number: i64,
    pub message: String,
}

/// The types that the parameters of a statement have on their way to the server, as a list of declarations.
pub fn declared_types(parameters: &[SqlParameter]) -> String {
    let types = parameters.iter().map(|parameter| match parameter {
        SqlParameter::Integer(_) | SqlParameter::NullInteger => "bigint",
        SqlParameter::Text(_) | SqlParameter::NullText => "nvarchar(4000)",
        SqlParameter::Binary8(_) => "varbinary(8000)",
    });
    types.zip(1..).map(|(kind, number)| format!("@P{number} {kind}")).collect::<Vec<_>>().join(",")
}

/// Whether the server can read this text with parameters of these types.
pub async fn refused_text(
    provider: &crate::MssqlProvider,
    sql: &str,
    types: &str,
) -> culprit_model::Result<Option<Refused>> {
    const SQL: &str = "SELECT TOP (1) /* culprit */ CONVERT(bigint,error_number) AS number,error_message AS message \
                       FROM sys.dm_exec_describe_first_result_set(@P1,@P2,0) WHERE error_number IS NOT NULL";
    let mut reader = patient_reader(provider);
    let parameters = [sql, types].map(|text| SqlParameter::Text(text.to_owned()));
    let result = reader.query(SQL, parameters.into(), 1).await.map_err(crate::read::ReadError::into_error);
    let rows = culprit_protocol::confirm_shutdown(reader.close().await, result)?;
    let refused = |row: &NativeRow| {
        Ok(Refused { number: crate::read::integer(row, "number")?, message: crate::read::text(row, "message")? })
    };
    rows.first().map(refused).transpose()
}

/// The release of a server, such as 16 for SQL Server 2022, and the number of the database that the provider signs in to.
pub async fn release_and_database(provider: &crate::MssqlProvider) -> culprit_model::Result<[i64; 2]> {
    const SQL: &str = "SELECT /* culprit */ CAST(PARSENAME(CONVERT(varchar(128),SERVERPROPERTY('ProductVersion')),4) AS int) AS major,\
                       CONVERT(int,DB_ID()) AS own_database";
    let mut reader = patient_reader(provider);
    let result = reader.query(SQL, vec![], 1).await.map_err(crate::read::ReadError::into_error);
    let row = culprit_protocol::confirm_shutdown(reader.close().await, result)?;
    let number = |name| crate::read::integer(&row[0], name);
    Ok([number("major")?, number("own_database")?])
}

/// The number of a table that the fixture's database really has. Its only index has the number 1. The server ends a question
/// about the counters of a table that it doesn't know.
pub async fn a_table(fixture: &OwnedSourceFixture) -> culprit_model::Result<i64> {
    const CREATE: &str = "DROP TABLE IF EXISTS dbo.culprit_a_table; \
                          CREATE TABLE dbo.culprit_a_table(id int NOT NULL PRIMARY KEY CLUSTERED)";
    const ITS_NUMBER: &str = "SELECT /* culprit fixture */ OBJECT_ID(N'dbo.culprit_a_table') AS number";
    let login = fixture.connection_config(fixture.database(), "culprit-a-table");
    let mut client = connect(&login, SessionKind::User).await?;
    batch(&mut client, CREATE).await;
    let row = query_one(&mut client, ITS_NUMBER).await.map_err(map_error)?;
    client.close().await.map_err(map_error)?;
    crate::read::integer(&row, "number")
}

/// Whether a statement can be answered at all is another question than how long it takes on a busy machine, or how much of
/// the answer fits into one page.
fn patient_reader(provider: &crate::MssqlProvider) -> crate::read::ReadSession {
    let ordinary = culprit_protocol::CollectionBudget::ordinary_read();
    let budget = culprit_protocol::CollectionBudget {
        statement_timeout_ms: 30_000,
        total_timeout_ms: 60_000,
        page_bytes: ordinary.total_bytes,
        ..ordinary
    };
    crate::read::ReadSession::new(provider.pool.clone(), budget)
}

mod busy_compilers;
mod busy_memory;
mod busy_tempdb;
mod handles;
mod held_row;
mod held_statement;
mod kept_rows;
pub mod replica_script;
pub use busy_compilers::{BusyCompilers, CompileLook, SeenRequest};
pub use busy_memory::BusyMemory;
pub use busy_tempdb::{FullTempdb, HotPage};
pub use handles::Handles;
pub use held_row::{HeldRow, leave_a_failure};
pub use held_statement::HeldStatement;
pub use kept_rows::{KeptRows, kept_rows};

/// Script rows at the native reader boundary of an isolated installed provider.
pub mod scripted {
    pub use super::replica_script as replication;
    #[cfg(debug_assertions)]
    pub use crate::activity::page_targets::script_support as page_targets;
    pub use crate::telemetry::compilation_script as compilation;
    pub use crate::telemetry::{StreamReply, StreamScript, cache_script as cache, catalog_script as catalog, recorded};
    pub use culprit_mssql_knowledge::catalog::reads::columnstore_rowgroups::fixture as columnstore;
    pub use culprit_mssql_knowledge::catalog::reads::full_text_populations::fixture as full_text;
    pub use culprit_mssql_knowledge::catalog::reads::table_memory::fixture as table_memory;
    pub use culprit_mssql_knowledge::query_store::reads::fixture::{
        closing_hour::ClosingHour,
        history as query_history,
        recorded_hours::{self, RecordedHours},
    };
    use culprit_mssql_knowledge::row::NativeRow;
    pub use culprit_mssql_knowledge::row::replace;
    pub fn pool_member() -> NativeRow {
        crate::resources::pool::test_support::identity_row()
    }
    pub fn pool_process_start() -> NativeRow {
        culprit_mssql_knowledge::resources::reads::history::pool::fixture::process_start(true)
    }
    pub fn pool_pressure(at: &str) -> NativeRow {
        crate::resources::pool::test_support::pressure(at)
    }
    pub fn instance_metadata() -> NativeRow {
        crate::instance::test_support::metadata()
    }
    pub fn azure_metadata() -> NativeRow {
        crate::instance::test_support::azure_metadata()
    }
    pub fn metadata_of(edition: i64) -> NativeRow {
        crate::instance::test_support::metadata_of(edition)
    }
    pub fn instance_epoch(ticks: i64) -> NativeRow {
        crate::instance::test_support::epoch(ticks)
    }
    pub fn database_context(edition: i64) -> NativeRow {
        culprit_mssql_knowledge::activity::reads::held::database_context::fixture::row(edition)
    }
    pub fn instance_pressure() -> NativeRow {
        culprit_mssql_knowledge::resources::reads::history::fixture::instance_pressure_row()
    }
    pub fn activity_metadata(session: i64) -> NativeRow {
        culprit_mssql_knowledge::activity::reads::held::fixture::metadata(session)
    }
    pub fn activity_memory_columns() -> Vec<NativeRow> {
        crate::activity::memory::fields::columns()
    }
    pub fn space_row() -> NativeRow {
        culprit_mssql_knowledge::operations::reads::fixture::space_row()
    }
    pub fn temp_space_row() -> NativeRow {
        culprit_mssql_knowledge::operations::reads::fixture::temp_space_row()
    }
    pub fn file_row() -> NativeRow {
        culprit_mssql_knowledge::operations::reads::fixture::file_row()
    }
    pub fn memory_clerks_row() -> NativeRow {
        culprit_mssql_knowledge::resources::reads::memory_clerks::fixture::row()
    }
    pub fn schedulers_row() -> NativeRow {
        culprit_mssql_knowledge::resources::reads::schedulers::fixture::schedulers_row()
    }
    pub fn schedulers_columns() -> Vec<NativeRow> {
        culprit_mssql_knowledge::resources::reads::schedulers::fixture::fixture_columns()
    }
    pub fn compilation_row() -> NativeRow {
        culprit_mssql_knowledge::query_store::reads::fixture::compilation_row()
    }
    pub fn demo_workload() -> culprit_mssql_knowledge::scan_workload::Workload {
        culprit_mssql_knowledge::query_store::reads::workload::history::fixture::demo_workload()
    }
    pub fn record_read_error_metrics(
        sql: &str,
        error: ScriptError,
        unconfirmed: bool,
    ) -> culprit_protocol::read_metrics::ClientReadMetrics {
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

    pub use crate::read::scripted::{
        BatchHandler, ConnectionHandler, ScanHandler, batch_provider, connected_provider, provider,
        provider_in_environment, scan_provider,
    };
    pub use culprit_mssql_knowledge::session::scripted::{Call, traced::ReadTrace};
    pub use culprit_mssql_knowledge::session::{ReadError as ScriptError, scripted::refusal};
}

pub use crate::activity::page_targets::native_tests::ag_redo_blocking::{
    AG_REDO_STREAM_ROWS, AG_SECONDARY_READER_APP, AgRedoBlockingFixture, run_ag_redo_blocking_case,
    save_ag_redo_blocking_receipt,
};

pub use crate::activity::page_targets::native_tests::late_text::{LATE_TEXT_HEAD, LateTextFixture, run_late_text_case};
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

pub use crate::conn::{configured_ca_extends_system_roots, parsed_tls_mode, parsed_tls_verification};
pub use crate::deadlocks::system_health::owned_fixture::{
    EventFile, Fixture as SystemHealthFixture, run as run_system_health_fixture,
};
pub use crate::indexes::{RowgroupFixture, with_rowgroup_fixture};
pub use crate::jobs::native_tests::cdc::{Fixture as CdcFixture, PRIVATE_PAYLOAD};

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

pub use crate::test_support::owned_case::{finish_case, require_active, unexpected, until_cancelled};
pub use crate::test_support::query_store_probes::{RECORDED_PROCEDURE, seed_closed_interval};
#[cfg(debug_assertions)]
pub use crate::test_support::suspect_pages_scan;
pub use crate::test_support::{FileOracle, ReplicaWorkload, TableMemoryControl, with_replica_workload};
pub use crate::test_support::{HeldRights, LimitedLogin, LoginChange, ON_ITS_DATABASE};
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

/// The provider that the product builds for this connection, for a fake TDS peer on loopback. It has no certificate.
pub fn unencrypted_provider(
    spec: &culprit_protocol::connection::ConnectionSpec,
) -> culprit_model::Result<crate::MssqlProvider> {
    let mut provider = crate::MssqlProvider::new(spec)?;
    std::sync::Arc::get_mut(&mut provider.pool).expect("nobody else has the new pool").turn_off_encryption();
    Ok(provider)
}

pub use crate::relational_inputs::native_tests::{
    run_scalar_fixture,
    scalar::archive_control::{
        HeldBlocker, ScalarEdit, UsedStatistic, change_forcing, current_statistics, used_statistic,
    },
    verify_scalar_actor_count,
};
