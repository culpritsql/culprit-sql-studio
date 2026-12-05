//! Maintenance checks: statistics gone stale, heaps, dead rows autovacuum hasn't reached, and transaction ID age.
//! What they share (autovacuum's thresholds for a table) is here; each check is a file of its own.

pub(crate) use crate::analysis::support::*;
pub(crate) use crate::{Check, Finding, SnapshotDraft as Snapshot};
pub(crate) use culprit_check_kit::maintenance::cleanup_holders_phrase;
pub(crate) use culprit_model::finding::{Category, CheckInfo, Confidence, SubjectKind};
pub(crate) use culprit_model::{Capability, Fix, Severity, Unit, format, t};

pub(crate) mod kit;
pub(crate) mod stale_stats;
#[cfg(test)]
mod words;

pub use crate::analysis::checks::mssql::heap_table::*;
pub use crate::analysis::checks::postgres::dead_rows::*;
pub use crate::analysis::checks::postgres::xid_age::*;
pub use stale_stats::*;

/// The checks this area registers (`crate::all()` runs every area's), in the order their findings tie.
pub(crate) const CHECKS: &[super::BuiltinCheck] = &{
    use super::BuiltinCheck::{Kit, Legacy};
    [
        Kit(&crate::engines::COLUMNAR_HEALTH_CHECK),
        Legacy(&StaleStatsCheck),
        Legacy(&HeapTableCheck),
        Legacy(&DeadRowsCheck),
        Kit(&XidAgeCheck),
        Kit(&crate::analysis::checks::postgres::multixact_age::MultixactAgeCheck),
    ]
};

pub(crate) fn short_date(iso: &str) -> String {
    iso.get(..10).unwrap_or(iso).to_string()
}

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
/// Dead rows past this many times a table's autovacuum trigger mean autovacuum is behind on it, not about to run.
pub(crate) const DEAD_MARGIN: f64 = 2.0;

/// An autovacuum setting as it applies to `t`: its own storage option, else the server's.
pub(crate) fn autovacuum_setting(snapshot: &Snapshot, t: &crate::TableStat, name: &str) -> Option<f64> {
    t.storage
        .as_ref()
        .and_then(|s| s.option(name))
        .or_else(|| snapshot.setting(name).and_then(|s| s.value.trim().parse::<f64>().ok()))
}

/// The rows changed (`analyze`) or dead (`vacuum`) at which autovacuum visits `t`: the table's own setting, else the
/// server's, else PostgreSQL's default. `None` with autovacuum off for it.
pub(crate) fn autovacuum_trigger(snapshot: &Snapshot, t: &crate::TableStat, live: f64, kind: &str) -> Option<f64> {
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
