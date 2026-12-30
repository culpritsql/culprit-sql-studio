//! What the histories send that are still declared elsewhere.
use crate::deadlock_history::reads::{continued, database, native, system_health as xel};
use crate::query_store::{
    QueryStoreReadMode,
    layout::NativeLayout,
    reads::{catalog_sql, intervals, page_server},
    variants::Availability,
};
use crate::resources::instance::pressure::instance_pressure_sql;
use crate::resources::reads::sql as resources;

/// The scheduler finds intervals and fetches definitions under the policy of the history, so their statements are here.
pub(crate) fn query_store() -> Vec<String> {
    let mut statements = vec![
        resources::DATABASE.latest(),
        instance_pressure_sql(),
        crate::query_store::intervals::CLOCK.to_owned(),
        intervals::page_sql(false),
        intervals::page_sql(true),
        intervals::exact_sql(),
        catalog_sql::options(),
        catalog_sql::MAX_PLAN.to_owned(),
        catalog_sql::REPLICAS.to_owned(),
    ];
    statements.extend(catalog_sql::definitions::templates());
    for (partitioned, step) in [
        (false, catalog_sql::HistoryStep::First),
        (false, catalog_sql::HistoryStep::Continue),
        (true, catalog_sql::HistoryStep::First),
        (true, catalog_sql::HistoryStep::Continue),
    ] {
        let mut layout = NativeLayout {
            edition: crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE,
            tempdb: false,
            log_bytes: false,
            page_server_reads: page_server::Availability::Unknown,
            waits: true,
            variants: Availability::Readable,
            mode: QueryStoreReadMode::ReadWrite,
            partitioned,
        };
        statements.push(catalog_sql::waits(step, &layout));
        for (tempdb, log_bytes) in [(false, false), (true, false), (false, true), (true, true)] {
            layout.tempdb = tempdb;
            layout.log_bytes = log_bytes;
            for availability in [
                page_server::Availability::Available,
                page_server::Availability::NotApplicable,
                page_server::Availability::Unavailable,
                page_server::Availability::Unknown,
            ] {
                layout.page_server_reads = availability;
                statements.push(catalog_sql::runtime(step, &layout));
            }
        }
    }
    statements
}

pub(crate) fn database_deadlocks() -> Vec<String> {
    vec![native::SERVER.to_owned(), database::CONFIGURATION.to_owned(), database::target_sql()]
}

pub(crate) fn system_health() -> Vec<String> {
    vec![xel::CONFIGURATION.to_owned(), instance_pressure_sql(), continued::events_sql()]
}
