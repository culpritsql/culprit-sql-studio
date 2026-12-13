//! Maintenance checks: statistics gone stale, heaps, dead rows autovacuum hasn't reached, and transaction ID age.
//! What they share (autovacuum's thresholds for a table) is here; each check is a file of its own.

pub(crate) use crate::analysis::support::{amount_severity_of, app_queries_in, query_impact};
pub(crate) use crate::{Finding, SnapshotDraft as Snapshot};
pub(crate) use culprit_check_kit::{
    predicate_columns::predicate_columns,
    statement_handle::{first_verb, names_table},
};
pub(crate) use culprit_model::finding::{Category, CheckInfo};
pub(crate) use culprit_model::sql::main_statement;
pub(crate) use culprit_model::{Capability, Severity, t};

pub(crate) mod stale_stats;
#[cfg(test)]
mod words;

pub(crate) use crate::analysis::checks::mssql::heap_table::HeapTableCheck;
pub(crate) use crate::analysis::checks::postgres::dead_rows::DeadRowsCheck;
#[cfg(test)]
pub(crate) use crate::analysis::checks::postgres::dead_rows::dead_rows;
pub(crate) use crate::analysis::checks::postgres::xid_age::XidAgeCheck;
pub(crate) use stale_stats::StaleStatsCheck;
#[cfg(test)]
pub(crate) use stale_stats::stale_stats;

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
pub(crate) fn data_cleanup_holders(snapshot: &Snapshot) -> Vec<culprit_model::resources::OpenTransaction> {
    snapshot
        .pressure
        .as_ref()
        .and_then(|pressure| pressure.native.retention.as_ref())
        .filter(|retention| retention.is_valid())
        .map(|retention| {
            retention
                .oldest_observed(culprit_postgres_knowledge::retention::CleanupHorizon::Data)
                .into_iter()
                .filter(|holder| {
                    holder
                        .transactions_behind(culprit_postgres_knowledge::retention::CleanupHorizon::Data)
                        .is_some_and(|age| age > 0)
                })
                .map(|holder| holder.display(culprit_postgres_knowledge::retention::CleanupHorizon::Data))
                .collect()
        })
        .unwrap_or_default()
}
