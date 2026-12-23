//! Native telemetry statements, including the read variants chosen by capability discovery.
use crate::activity::reads::IdentityDetail;
use crate::activity::{self, WaitScope};
use crate::catalog::reads::settings;
use crate::local_source::{self, Detail};
use crate::deadlock_history::reads::{database, native, system_health};
use crate::memory_failures;
use crate::operations::reads::{
    Kind, log, open_transactions, queues,
    version_store::{self, persistent},
};
use crate::plan_cache::reads::{actual, cache_entry_memory, relational_inputs, retained_definitions};
use crate::query_store::reads::{catalog_sql, costs};
use crate::replication::AvailabilityColumns;
use crate::resources::{
    hyperscale_log_components as hyperscale,
    performance::{CounterRead, PROFILE, counter_query},
    pool,
    reads::{
        memory_clerks, performance,
        processors::{self, cpu},
        schedulers, sql, storage_io, tempdb_metadata_memory as tempdb,
    },
};
use culprit_model::Result;
use culprit_protocol::CollectionBudget;

/// Azure SQL Database has no settings of a server, and its rows need no frame that names their database.
pub(crate) fn settings() -> Vec<String> {
    let mut statements = settings::Kind::ALL.map(settings::current_query).to_vec();
    let azure = settings::Kind::ALL.into_iter().filter(|kind| *kind != settings::Kind::Server);
    statements.extend(azure.map(|kind| settings::query(kind, "")));
    statements
}

pub(crate) fn pool_settings() -> Vec<String> {
    vec![pool::SETTINGS_LAYOUT_SQL.to_owned(), pool::pool_current_settings_query()]
}

pub(crate) fn cleanup() -> Vec<String> {
    let mut statements = version_cleanup();
    statements.push(crate::session::CLOCK.to_owned());
    statements
}

fn version_cleanup() -> Vec<String> {
    vec![
        open_transactions::OLDEST.to_owned(),
        version_store::SQL.to_owned(),
        persistent::LAYOUT.to_owned(),
        persistent::adr_query(),
        persistent::STATISTICS.to_owned(),
    ]
}

pub(crate) fn memory_failures() -> Vec<String> {
    vec![memory_failures::PLATFORM_SQL.to_owned(), memory_failures::history_sql()]
}

pub(super) fn deadlock_history() -> Vec<String> {
    vec![database::CONFIGURATION.to_owned(), database::target_sql(), native::SERVER.to_owned(), native::read_sql(false)]
}

pub(super) fn system_health() -> Vec<String> {
    vec![system_health::CONFIGURATION.to_owned(), native::read_sql(false)]
}

pub(super) fn resource_history() -> Vec<String> {
    vec![sql::DATABASE.inventory(), sql::DATABASE.windowed()]
}

pub(super) fn pool_resource_history() -> Vec<String> {
    vec![pool::pool_identity_query(), sql::POOL.latest(), sql::POOL.inventory(), sql::POOL.windowed()]
}

pub(crate) fn process_cpu() -> Vec<String> {
    vec![processors::topology_sql(true), cpu::native::pool_sql(), cpu::native::history_sql()]
}

pub(crate) fn database_counters() -> culprit_model::Result<Vec<String>> {
    Ok(vec![performance::database::query(PROFILE.database_field_ids.len() + 1)?])
}

pub(crate) fn suspect_pages() -> Vec<String> {
    vec![Kind::SuspectPages.sql()]
}

pub(crate) fn cache_entry_memory() -> Vec<String> {
    vec![cache_entry_memory::sql::selected(), relational_inputs::sql::VERIFY.to_owned()]
}

/// The jobs of an instance, whose layout query names the permission that its version has.
pub(crate) fn agent_jobs() -> Vec<String> {
    use crate::agent_jobs::reads::{layout, sql};
    let mut statements = sql::templates();
    statements.extend([
        layout::query(15),
        layout::query(16),
        crate::resources::instance::pressure::instance_pressure_sql(),
    ]);
    statements
}

pub(crate) fn backup_history() -> Vec<String> {
    use crate::backup_history::{MssqlBackupHistoryProfile as Profile, history_sql, metadata_sql};
    let profiles = [Profile::AzureSqlDatabase, Profile::SqlServerMsdb];
    let mut statements = vec![local_source::query(IdentityDetail::Endpoint, Detail::Authority)];
    statements.extend(profiles.into_iter().flat_map(|profile| [metadata_sql(profile), history_sql(profile)]));
    under_load(statements)
}

/// What the event session of the whole server kept.
pub(crate) fn native_failures() -> Vec<String> {
    use crate::native_failures::reads::{SYSTEM_HEALTH_CONFIGURATION, system_health_events_sql};
    vec![SYSTEM_HEALTH_CONFIGURATION.to_owned(), system_health_events_sql(false)]
}

/// What the event session of one Azure SQL database kept.
pub(crate) fn database_native_failures() -> Vec<String> {
    use crate::native_failures::reads::{DATABASE_CONFIGURATION, PLATFORM_EDITION, database_target_sql};
    vec![PLATFORM_EDITION.to_owned(), DATABASE_CONFIGURATION.to_owned(), database_target_sql()]
}

/// A read that starts once the load of its server or of its database allows it.
pub(crate) fn under_load(mut object: Vec<String>) -> Vec<String> {
    object.extend([sql::DATABASE.latest(), crate::resources::instance::pressure::instance_pressure_sql()]);
    object
}

/// A read under a check of its load that ends with the clock.
pub(crate) fn admitted(mut object: Vec<String>) -> Vec<String> {
    object.push(crate::session::CLOCK.to_owned());
    under_load(object)
}

pub(super) fn retained_plans(budget: &CollectionBudget) -> Result<Vec<String>> {
    let mut statements =
        vec![crate::plan_capture::layout::Detail::PlanFacilities.query(), actual::SETTING_SQL.to_owned()];
    statements.extend(retained_definitions::templates(budget)?);
    Ok(statements)
}

pub(super) fn log_components() -> Vec<String> {
    vec![hyperscale::LAYOUT.to_owned(), hyperscale::COMPONENTS.to_owned()]
}

pub(super) fn query_compilation() -> Vec<String> {
    vec![catalog_sql::options(), costs::compilation_sql(), costs::compilation_snapshot_sql()]
}

pub(crate) fn operational() -> Vec<String> {
    let mut statements = version_cleanup();
    statements.extend([
        crate::catalog::reads::database_properties::query(),
        Kind::Log.sql(),
        Kind::Filegroups.sql(),
        Kind::Sequences.sql(),
        storage_io::sql::statement(storage_io::Selection::Database),
        queues::MEMORY.to_owned(),
        queues::WORKERS.to_owned(),
        queues::COMPILATION.to_owned(),
    ]);
    statements
}

pub(crate) fn pool_operational() -> Vec<String> {
    let mut statements = vec![
        memory_clerks::query(),
        counter_query(CounterRead::Pool),
        storage_io::sql::statement(storage_io::Selection::Pool),
        Kind::Temp.sql(),
    ];
    statements.extend(schedulers::templates());
    statements
}

pub(crate) fn shared_operational() -> Vec<String> {
    let mut statements = vec![
        crate::resources::instance::pressure::instance_pressure_sql(),
        Kind::Temp.sql(),
        log::TEMPDB_LAYOUT.to_owned(),
        Kind::TempLog.sql(),
        memory_clerks::query(),
        tempdb::in_tempdb(tempdb::LAYOUT),
        tempdb::consumers_sql(),
        processors::topology_sql(true),
        crate::request_work::compiler::GATEWAY_SQL.to_owned(),
        counter_query(CounterRead::Instance),
    ];
    statements.extend(schedulers::templates());
    statements
}

/// What the newest server says about its availability groups.
pub(crate) const ALL_AVAILABILITY_COLUMNS: AvailabilityColumns = AvailabilityColumns {
    lag: true,
    primary_role: true,
    distributed: true,
    basic: true,
    dtc: true,
    database_failover: true,
    cluster: true,
    required_secondaries: true,
    sequence: true,
    seeding: true,
    read_write_routing: true,
};

pub(crate) fn replication() -> Vec<String> {
    use crate::replication::{
        GEO, LAYOUT, availability_sql, hyperscale_sql,
        reads::{authority, azure_state, hyperscale, native::guarded_sql},
    };
    under_load(vec![
        guarded_sql(LAYOUT),
        guarded_sql(GEO),
        guarded_sql(&availability_sql(AvailabilityColumns::default())),
        guarded_sql(&availability_sql(ALL_AVAILABILITY_COLUMNS)),
        guarded_sql(&authority::layout_sql()),
        guarded_sql(&azure_state::sql(1)),
        guarded_sql(&hyperscale_sql(hyperscale::MAX_TOPOLOGY_ROWS + 1, 1)),
    ])
}
