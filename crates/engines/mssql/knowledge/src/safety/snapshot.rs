//! Native telemetry statements, including the read variants chosen by capability discovery.
use crate::operations::reads::{Kind, cleanup, log, queues};
use crate::resources::{
    performance::{CounterRead, counter_query},
    reads::{memory_clerks, processors, schedulers, sql, storage_io, tempdb_metadata_memory as tempdb},
};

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

pub(crate) fn operational() -> Vec<String> {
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
