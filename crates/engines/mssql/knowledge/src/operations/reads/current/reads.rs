//! The operational state that a collector reads by itself: of a database, of the server that it's on, and of an elastic
//! pool. All three fill the same dataset, and each one asks for what belongs to its own subject.
use super::pool;
use crate::capture_recipes::{CaptureLimit, Most::AtMost, Reader, Selects, Uses};
use crate::dataset::PlainSubject;
use crate::operations::reads::{Kind, cleanup, log, queues};
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::reads::{
    Cost, DeclaredRecipe, Hidden, Lacking, OnStandby, OwnRead, PartWithRights, ReadId, Recipe, Repeats, WithoutRights,
};
use crate::resources::performance::{CounterRead, counter_query};
use crate::resources::reads::{
    memory_clerks, processors, schedulers, storage_io, tempdb_metadata_memory as tempdb_metadata,
};
use crate::rights;
use crate::safety::{Admission, DeclaredSql, Owner};
use crate::sources;
use culprit_model::SharedResourceKind;
use culprit_protocol::{CollectionBudget, DatasetFields, RecipePurpose, recipes::RecipeSubject};

/// The files, the queues and the row versions of one database, and what limits it.
pub struct DatabaseOperational;

impl DeclaredRecipe for DatabaseOperational {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.operational"),
        version: 16,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        editions: crate::platform::CATALOG_EDITIONS,
        rights: rights::STATE,
        without_rights: WithoutRights::Refused,
        parts: &[
            PartWithRights {
                rights: rights::DEFINITION,
                hides: &[],
                lacks: &[Lacking::RowsOf(sources::SEQUENCE_CAPACITY.name)],
            },
            PartWithRights {
                rights: rights::SERVER_STATE_IN_A_POOL,
                hides: &[Hidden::View("sys.dm_db_log_space_usage"), Hidden::View("sys.dm_os_tasks")],
                lacks: &[Lacking::RowsOf(sources::LOG_CAPACITY.name), Lacking::RowsOf(sources::WORKER_QUEUE.name)],
            },
            cleanup::OPEN_TRANSACTIONS_IN_A_POOL,
            cleanup::PERSISTENT_VERSIONS_IN_A_POOL,
        ],
        limit: CaptureLimit::Inclusive(bounded_budget),
        // The highest number of the measured releases, at any size. After a start, the first read of a very large database can
        // reach its limit of a second for one statement. Then the next one comes five minutes later.
        cost: Cost::Measured(Uses {
            workers: AtMost(1),
            data_reads: AtMost(5_271),
            log_writes: AtMost(1_728),
            memory_grants: AtMost(0),
            ..Uses::UNMEASURED
        }),
        repeats: Repeats::AsForEveryEngine,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: true,
        sql: DeclaredSql {
            // Azure SQL Database also says which elastic pool the database is in, if the login sees when the server started.
            // No SQL Server gets that question, so the measured numbers don't have it.
            admission: Admission::State(&[Owner::AzureDatabaseAndLogRates, Owner::LocalDatabaseAndLogRates]),
            statements: |_, _| Ok(database_statements()),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        super::fixture::databases()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "logical_name": "sample-data", "type_description": "ROWS", "size_pages": "128" })
    }
}

impl OwnRead for DatabaseOperational {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::Operational);
    const SOURCES: &'static [&'static str] = &[
        sources::DATABASE_PROPERTIES.name,
        sources::LOG_CAPACITY.name,
        sources::FILE_CAPACITY.name,
        sources::SEQUENCE_CAPACITY.name,
        sources::SUSPECT_PAGES.name,
        sources::FILE_LATENCY.name,
        sources::PENDING_GRANTS.name,
        sources::WORKER_QUEUE.name,
        sources::COMPILATION_QUEUE.name,
        sources::VERSION_STORE.name,
        sources::OPEN_TRANSACTIONS.name,
        sources::PERSISTENT_VERSION_STORE.name,
        sources::CONFIGURED_LOG_RATES.name,
    ];
    const READER: Reader = Reader::Operational;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

fn database_statements() -> Vec<String> {
    let mut statements = cleanup::statements();
    statements.extend([
        crate::catalog::reads::database_properties::query(),
        Kind::Log.sql(),
        Kind::Filegroups.sql(),
        Kind::Sequences.sql(),
        storage_io::sql::statement(storage_io::Selection::Database),
        queues::MEMORY.to_owned(),
        queues::workers(),
        queues::COMPILATION.to_owned(),
    ]);
    statements
}

/// A collector asks this every five minutes. The first time, SQL Server compiles the statements and reads its views from disk,
/// and that took up to 418 ms of processor time on a test server. After that it was 339 ms at most, and 63 in the middle. So
/// the read needs at most 0.14 % of one core. It wrote to the log of the database once, with cold caches.
const USES_OF_A_SERVER: Uses = Uses {
    workers: AtMost(1),
    data_reads: AtMost(474),
    log_writes: AtMost(242),
    memory_grants: AtMost(0),
    at_high_cpu: None,
    at_busy_disk: None,
};

/// The memory, the processors and tempdb of a server, which all of its databases share.
pub struct InstanceOperational;

impl DeclaredRecipe for InstanceOperational {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.shared-operational"),
        version: 14,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: &[],
        rights: rights::INSTANCE_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[
            PartWithRights {
                rights: rights::TEMPDB_DEFINITION_ON_SQL_SERVER,
                hides: &[],
                lacks: &[
                    Lacking::RowsOf(sources::LOG_CAPACITY.name),
                    Lacking::RowsOf(sources::TEMPDB_METADATA_MEMORY.name),
                ],
            },
            // It never keeps the metadata of tempdb in memory.
            PartWithRights {
                rights: rights::TEMPDB_DEFINITION_ON_A_MANAGED_INSTANCE,
                hides: &[],
                lacks: &[Lacking::RowsOf(sources::LOG_CAPACITY.name)],
            },
        ],
        limit: CaptureLimit::Inclusive(server_budget),
        cost: Cost::Measured(USES_OF_A_SERVER),
        repeats: Repeats::AsForEveryEngine,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: true,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::Instance]),
            statements: |_, _| Ok(instance_statements()),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        super::fixture::instances()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "native_name": "tempdb", "reuse_wait": "ACTIVE_TRANSACTION" })
    }
}

impl OwnRead for InstanceOperational {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::Operational);
    const SOURCES: &'static [&'static str] = &[
        sources::TEMP_CAPACITY.name,
        sources::LOG_CAPACITY.name,
        sources::MEMORY_CLERKS.name,
        sources::TEMPDB_METADATA_MEMORY.name,
        sources::INSTANCE_RESOURCES.name,
        sources::SCHEDULERS.name,
        sources::PERFORMANCE_COUNTERS.name,
        sources::PROCESSOR_TOPOLOGY.name,
        sources::COMPILATION_GATEWAYS.name,
    ];
    const READER: Reader = Reader::Operational;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

fn instance_statements() -> Vec<String> {
    let mut statements = vec![
        crate::resources::instance::pressure::instance_pressure_sql(),
        Kind::Temp.sql(),
        log::TEMPDB_LAYOUT.to_owned(),
        Kind::TempLog.sql(),
        memory_clerks::query(),
        tempdb_metadata::in_tempdb(tempdb_metadata::LAYOUT),
        tempdb_metadata::consumers_sql(),
        processors::topology_sql(true),
        crate::request_work::compiler::GATEWAY_SQL.to_owned(),
        counter_query(CounterRead::Instance),
    ];
    statements.extend(schedulers::templates());
    statements
}

/// The same of the server that an elastic pool runs on, as far as the pool sees it.
pub struct PoolOperational;

impl DeclaredRecipe for PoolOperational {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.pool-operational"),
        version: 4,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Shared(SharedResourceKind::Pool)],
        editions: &[crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE],
        rights: rights::POOL_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Source(pool::bounded_budget),
        cost: Cost::Unmeasured("only Azure SQL Database answers it"),
        repeats: Repeats::AsForEveryEngine,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: true,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::PoolProcess]),
            statements: |_, _| Ok(pool_statements()),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        super::fixture::pools()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "native_name": "User Connections", "native_object": "SQLServer:General Statistics" })
    }
}

impl OwnRead for PoolOperational {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::Operational);
    const SOURCES: &'static [&'static str] = &crate::resources::pool::MSSQL_POOL_OPERATIONAL_SOURCES;
    const READER: Reader = Reader::Operational;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

fn pool_statements() -> Vec<String> {
    let mut statements = vec![
        memory_clerks::query(),
        counter_query(CounterRead::Pool),
        storage_io::sql::statement(storage_io::Selection::Pool),
        Kind::Temp.sql(),
    ];
    statements.extend(schedulers::templates());
    statements
}

fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_queries: requested.max_queries.min(36),
        max_snapshot_rows: requested.max_snapshot_rows.min(512),
        page_rows: requested.page_rows.min(128),
        page_bytes: requested.page_bytes.min(256 * 1024),
        total_bytes: requested.total_bytes.min(4 * 1024 * 1024),
        max_pages: requested.max_pages.min(64),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(15_000),
        ..requested.clone()
    }
}

/// The counters of 64 groups and 64 pools with long names have some 400 KiB.
fn server_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget { page_bytes: requested.page_bytes.min(512 * 1024), ..bounded_budget(requested) }
}
