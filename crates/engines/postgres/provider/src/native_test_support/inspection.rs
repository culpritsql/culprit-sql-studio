//! Native operations used to compare owned fixture reads and their authenticated output.
pub use crate::{
    catalog::{columns, foreign_keys, indexes, tables},
    native::{
        activity::{ActivityFrame, decode_row},
        local_context::Context,
        readable_secondary_recovery::read as read_recovery_endpoint,
        replication::acquire as read_replication,
    },
    probe::probe,
    telemetry::activity::reader::capture as capture_activity,
    trust::begin,
    wire::connector,
};
pub async fn statement_workload(
    reader: &mut impl crate::read::QueryRead,
    probe: &crate::probe::Probe,
    options: &culprit_model::snapshot_options::SnapshotOptions,
) -> culprit_model::Result<Option<culprit_postgres_knowledge::scan::PostgresWorkload>> {
    Ok(crate::workload::collect_workload(reader, probe, options).await?.map(|capture| capture.workload))
}

pub mod metadata {
    pub use crate::native::metadata::{Metadata, activity, read};
}
pub mod transaction {
    pub use crate::native::transaction_metadata::{TransactionSelection, capture, observe_point};
}
pub mod cache {
    pub use crate::native::activity::transaction_metadata::{Reading, classify, read};
}
pub mod blocking {
    pub use crate::native::activity::blocking::capture::{BlockingSelection, capture};
}
pub mod settings {
    pub use crate::native::settings::{capture_query, capture_rows};
}
pub fn held_connector(driver: &crate::PostgresProvider) -> &culprit_pgwire_host::Connector {
    &driver.connector
}
pub fn owner() -> culprit_model::ResolvedEngine {
    crate::native_owner()
}
pub fn roster() -> culprit_model::Roster {
    crate::native_roster()
}
pub fn quote_ident(name: &str) -> String {
    crate::rows::quote_ident(name)
}
pub mod local_context {
    pub use crate::native::local_context::{Context, SameConnection, complete};
}
pub use crate::native::statements::GUARDED_COLUMNS;
