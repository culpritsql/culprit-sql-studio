//! Both scheduled steps share a single policy. Include the native interval,
//! replica, fragment and referenced definition projections in its fingerprint.
use crate::query_store::{
    QueryStoreReadMode,
    layout::NativeLayout,
    reads::{catalog_sql as sql, intervals, page_server},
    variants::Availability,
};

pub(super) fn templates() -> Vec<String> {
    let mut statements = vec![
        crate::query_store::intervals::CLOCK.to_owned(),
        intervals::page_sql(false),
        intervals::page_sql(true),
        intervals::exact_sql(),
        sql::options(),
        sql::MAX_PLAN.to_owned(),
        sql::REPLICAS.to_owned(),
    ];
    statements.extend(sql::definitions::templates());
    for (partitioned, step) in [
        (false, sql::HistoryStep::First),
        (false, sql::HistoryStep::Continue),
        (true, sql::HistoryStep::First),
        (true, sql::HistoryStep::Continue),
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
        statements.push(sql::waits(step, &layout));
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
                statements.push(sql::runtime(step, &layout));
            }
        }
    }
    statements
}
