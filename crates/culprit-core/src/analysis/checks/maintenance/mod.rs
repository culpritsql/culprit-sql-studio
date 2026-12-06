//! Maintenance checks: statistics gone stale, heaps, dead rows autovacuum hasn't reached, and transaction ID age.
//! What they share (autovacuum's thresholds for a table) is here; each check is a file of its own.

pub(crate) use crate::analysis::support::{
    amount_severity_of, app_queries_in, first_verb, main_statement, names_table, plan_statistics, predicate_columns,
    query_impact,
};
#[cfg(test)]
pub(crate) use crate::analysis::support::{finding, mssql, subject};
pub(crate) use crate::{Finding, SnapshotDraft as Snapshot};
pub(crate) use culprit_model::finding::{Category, CheckInfo};
pub(crate) use culprit_model::{Capability, Severity, t};

pub(crate) mod stale_stats;
#[cfg(test)]
mod words;

pub(crate) use crate::analysis::checks::mssql::heap_table::HeapTableCheck;
pub use crate::analysis::checks::mssql::heap_table::heap_table_info;
pub(crate) use crate::analysis::checks::postgres::dead_rows::DeadRowsCheck;
#[cfg(test)]
pub(crate) use crate::analysis::checks::postgres::dead_rows::dead_rows;
pub use crate::analysis::checks::postgres::dead_rows::dead_rows_info;
pub(crate) use crate::analysis::checks::postgres::xid_age::XidAgeCheck;
pub use crate::analysis::checks::postgres::xid_age::xid_age_info;
#[cfg(test)]
pub(crate) use stale_stats::stale_stats;
pub use stale_stats::stale_stats_info;
pub(crate) use stale_stats::{CHANGES_SINCE_UPDATE, StaleStatsCheck};

/// The checks this area registers (`crate::all()` runs every area's), in the order their findings tie.
pub(crate) const CHECKS: &[super::BuiltinCheck] = &[
    &crate::engines::COLUMNAR_HEALTH_CHECK,
    &StaleStatsCheck,
    &HeapTableCheck,
    &DeadRowsCheck,
    &XidAgeCheck,
    &crate::analysis::checks::postgres::multixact_age::MultixactAgeCheck,
];

/// Native data horizons only. A larger catalog horizon cannot hide a smaller application-data hold.
pub(crate) fn data_cleanup_holders(snapshot: &Snapshot) -> Vec<crate::OpenTransaction> {
    snapshot
        .pressure
        .as_ref()
        .and_then(|pressure| pressure.native.retention.as_ref())
        .filter(|retention| retention.is_valid())
        .map(|retention| {
            retention
                .oldest_observed(crate::telemetry::CleanupHorizon::Data)
                .into_iter()
                .filter(|holder| {
                    holder.transactions_behind(crate::telemetry::CleanupHorizon::Data).is_some_and(|age| age > 0)
                })
                .map(|holder| holder.display(crate::telemetry::CleanupHorizon::Data))
                .collect()
        })
        .unwrap_or_default()
}
