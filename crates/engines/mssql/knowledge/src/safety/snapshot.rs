//! Native telemetry statements, including the read variants chosen by capability discovery.
use crate::activity::{self, WaitScope};
use crate::catalog::reads::{database_properties, settings};
use crate::deadlock_history::reads::{database, native, system_health};
use crate::memory_failures;
use crate::operations::reads::{
    Kind, open_transactions, queues,
    version_store::{self, persistent},
};
use crate::plan_cache::reads::{actual, cache_entry_memory, retained_definitions};
use crate::query_store::reads::{catalog_sql, costs};
use crate::resources::{
    hyperscale_log_components as hyperscale,
    instance::pressure,
    performance::{CounterRead, counter_query},
    pool,
    reads::{
        memory_clerks,
        processors::{self, cpu},
        schedulers, sql, storage_io, tempdb_metadata_memory as tempdb,
    },
};
use culprit_model::Result;
use culprit_protocol::CollectionBudget;

pub(super) fn settings() -> Vec<String> {
    let mut statements = vec![database_properties::query()];
    for kind in settings::Kind::ALL {
        statements.extend([settings::current_query(kind), settings::query(kind, "")]);
    }
    statements
}

pub(super) fn cleanup() -> Vec<String> {
    vec![
        open_transactions::OLDEST.to_owned(),
        version_store::SQL.to_owned(),
        persistent::LAYOUT.to_owned(),
        persistent::adr_query(),
        persistent::STATISTICS.to_owned(),
    ]
}

pub(super) fn memory_failures() -> Vec<String> {
    vec![memory_failures::PLATFORM_SQL.to_owned(), memory_failures::history_sql()]
}

pub(super) fn deadlock_history() -> Vec<String> {
    vec![database::CONFIGURATION.to_owned(), database::target_sql(), native::SERVER.to_owned(), native::read_sql(false)]
}

pub(super) fn system_health() -> Vec<String> {
    vec![system_health::CONFIGURATION.to_owned(), native::read_sql(false)]
}

fn pool_authority() -> [String; 3] {
    [pool::pool_identity_query(), pool::current_pool_identity_query(), sql::POOL.latest()]
}

pub(super) fn wait_counters() -> Vec<String> {
    let mut statements = vec![activity::waits_sql(WaitScope::Database), activity::waits_sql(WaitScope::ElasticPool)];
    statements.extend(pool_authority());
    statements
}

pub(super) fn instance_wait_counters() -> Vec<String> {
    vec![activity::waits_sql(WaitScope::Server)]
}

pub(super) fn cache_entry_memory() -> Vec<String> {
    vec![cache_entry_memory::sql::selected()]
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

pub(super) fn operational() -> Vec<String> {
    let mut statements = cleanup();
    statements.extend(Kind::SCAN.into_iter().filter(|kind| *kind != Kind::Temp).map(Kind::sql));
    statements.extend([
        storage_io::sql::statement(storage_io::Selection::Database),
        queues::MEMORY.to_owned(),
        queues::WORKERS.to_owned(),
        queues::COMPILATION.to_owned(),
    ]);
    statements
}

pub(super) fn shared_operational() -> Vec<String> {
    let mut statements = vec![
        Kind::Temp.sql(),
        Kind::TempLog.sql(),
        memory_clerks::query(),
        tempdb::in_tempdb(tempdb::LAYOUT),
        tempdb::in_tempdb(tempdb::CONSUMERS),
        processors::topology_sql(false),
        processors::topology_sql(true),
        cpu::native::pool_sql(),
        cpu::native::history_sql(),
        pressure::instance_pressure_sql(),
        crate::request_work::compiler::GATEWAY_SQL.to_owned(),
        counter_query(CounterRead::Instance),
        counter_query(CounterRead::Pool),
        storage_io::sql::statement(storage_io::Selection::Pool),
    ];
    statements.extend(schedulers::templates());
    statements.extend(pool_authority());
    statements
}
