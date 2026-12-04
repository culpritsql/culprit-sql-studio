//! Maintenance checks: statistics gone stale, heaps, dead rows autovacuum hasn't reached, and transaction ID age.
//! What they share (autovacuum's thresholds for a table) is here; each check is a file of its own.

pub(crate) use crate::support::*;
pub(crate) use culprit_core::{Check, Finding, SnapshotDraft as Snapshot};
pub(crate) use culprit_model::finding::{Category, CheckInfo, Confidence, SubjectKind};
pub(crate) use culprit_model::{Capability, Fix, Metric, Severity, Unit, format, t};

pub(crate) mod kit;
pub(crate) mod stale_stats;
#[cfg(test)]
mod words;

pub use crate::checks::mssql::heap_table::*;
pub use crate::checks::postgres::dead_rows::*;
pub use crate::checks::postgres::xid_age::*;
pub use stale_stats::*;

/// The checks this area registers (`crate::all()` runs every area's), in the order their findings tie.
pub(crate) const CHECKS: &[&dyn Check] = &[
    &crate::checks::clickhouse::clickhouse_health::ClickHouseHealthCheck,
    &StaleStatsCheck,
    &HeapTableCheck,
    &DeadRowsCheck,
    &XidAgeCheck,
    &crate::checks::postgres::multixact_age::MultixactAgeCheck,
];

pub(crate) fn short_date(iso: &str) -> String {
    iso.get(..10).unwrap_or(iso).to_string()
}

/// What holds cleanup back, and how far behind when known: "session 4242, 5.0M transactions behind".
pub(crate) fn cleanup_holder_phrase(h: &culprit_core::OpenTransaction) -> String {
    use culprit_core::CleanupHolder::{PreparedTransaction, ReplicationSlot, Session};
    let name = &h.session;
    match (h.holder, h.xid_age.filter(|a| *a > 0.0).map(format::count)) {
        (PreparedTransaction, None) => t!("common.cleanup_holder.prepared", name = name),
        (PreparedTransaction, Some(behind)) => {
            t!("common.cleanup_holder.prepared_behind", name = name, behind = behind)
        }
        (ReplicationSlot, None) => t!("common.cleanup_holder.slot", name = name),
        (ReplicationSlot, Some(behind)) => t!("common.cleanup_holder.slot_behind", name = name, behind = behind),
        (Session, None) => t!("common.cleanup_holder.session", name = name),
        (Session, Some(behind)) => t!("common.cleanup_holder.session_behind", name = name, behind = behind),
    }
}

/// Native data horizons only. A larger catalog horizon cannot hide a smaller application-data hold.
pub(crate) fn data_cleanup_holders(snapshot: &Snapshot) -> Vec<culprit_core::OpenTransaction> {
    snapshot
        .pressure
        .as_ref()
        .and_then(|pressure| pressure.retention.as_ref())
        .filter(|retention| retention.is_valid())
        .map(|retention| {
            retention
                .oldest_observed(culprit_core::telemetry::CleanupHorizon::Data)
                .into_iter()
                .filter(|holder| {
                    holder.transactions_behind(culprit_core::telemetry::CleanupHorizon::Data).is_some_and(|age| age > 0)
                })
                .map(|holder| holder.display(culprit_core::telemetry::CleanupHorizon::Data))
                .collect()
        })
        .unwrap_or_default()
}
pub(crate) fn cleanup_holders_phrase(holders: &[culprit_core::OpenTransaction]) -> String {
    format::list(&holders.iter().map(cleanup_holder_phrase).collect::<Vec<_>>())
}

/// Dead rows past this many times a table's autovacuum trigger mean autovacuum is behind on it, not about to run.
pub(crate) const DEAD_MARGIN: f64 = 2.0;

/// An autovacuum setting as it applies to `t`: its own storage option, else the server's.
pub(crate) fn autovacuum_setting(snapshot: &Snapshot, t: &culprit_core::TableStat, name: &str) -> Option<f64> {
    t.storage
        .as_ref()
        .and_then(|s| s.option(name))
        .or_else(|| snapshot.setting(name).and_then(|s| s.value.trim().parse::<f64>().ok()))
}

/// The rows changed (`analyze`) or dead (`vacuum`) at which autovacuum visits `t`: the table's own setting, else the
/// server's, else PostgreSQL's default. `None` with autovacuum off for it.
pub(crate) fn autovacuum_trigger(
    snapshot: &Snapshot,
    t: &culprit_core::TableStat,
    live: f64,
    kind: &str,
) -> Option<f64> {
    let off = t.storage.as_ref().is_some_and(|s| s.autovacuum_off())
        || snapshot.setting("autovacuum").is_some_and(|s| !matches!(s.value.trim(), "on" | "true" | "1"));
    if off {
        return None;
    }
    let threshold = autovacuum_setting(snapshot, t, &format!("autovacuum_{kind}_threshold")).unwrap_or(50.0);
    let factor = autovacuum_setting(snapshot, t, &format!("autovacuum_{kind}_scale_factor"))
        .unwrap_or(if kind == "analyze" { 0.1 } else { 0.2 });
    let trigger = threshold + factor * live;
    let cap = (kind == "vacuum").then(|| autovacuum_setting(snapshot, t, "autovacuum_vacuum_max_threshold")).flatten();
    Some(cap.filter(|c| *c >= 0.0).map_or(trigger, |c| trigger.min(c)))
}
