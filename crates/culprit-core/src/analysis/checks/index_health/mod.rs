//! Index-set shape: indexes that overlap a better-used one, tables carrying many indexes under heavy writes, and tables
//! read in full over and over. Every engine where the statistics exist.

use crate::{Finding, IndexStat, QueryStat, SnapshotDraft as Snapshot};
use culprit_model::Capability;
use culprit_model::finding::{Category, CheckInfo};

use crate::analysis::indexes::{measured_writes, scan_groups_in};

use crate::analysis::support::*;

mod over_indexed;
mod overlapping_index;
mod scan_heavy;

pub use over_indexed::*;
pub use overlapping_index::*;
pub use scan_heavy::*;

/// The checks this area registers (`crate::all()` runs every area's), in the order their findings tie.
pub(crate) const CHECKS: &[super::BuiltinCheck] = &{
    use super::BuiltinCheck::Kit;
    [Kit(&OverlappingIndexCheck), Kit(&OverIndexedCheck), Kit(&ScanHeavyCheck)]
};

/// Reversible first step: disable, hide or ignore where available, otherwise drop (keep the definition).
/// An index that is already disabled, hidden or invalid is ready to drop.
pub(crate) fn hide_index_sql_in(snapshot: &Snapshot, i: &IndexStat, access: crate::EngineAccess) -> String {
    let profile = access.profile();
    if !i.is_disabled
        && let Some(sql) = profile.hide_index(profile.server_policy(&snapshot.server), &i.schema, &i.table, &i.name)
    {
        return sql;
    }
    drop_index_for_snapshot_in(snapshot, &i.schema, &i.table, &i.name, profile)
}
