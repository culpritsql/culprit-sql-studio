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

pub use over_indexed::over_indexed_info;
pub(crate) use over_indexed::{
    MANY_INDEXES, MANY_WRITES_A_DAY, OverIndexedCheck, index_writes_in, over_indexed_declaration,
};
pub use overlapping_index::overlapping_index_info;
pub(crate) use overlapping_index::{
    OverlappingIndexCheck, overlapping_index_declaration, overlapping_index_finding_id, overlapping_pairs_in,
};
#[cfg(test)]
pub(crate) use scan_heavy::bind;
pub use scan_heavy::scan_heavy_info;
pub(crate) use scan_heavy::{ScanHeavyCheck, full_scans_measured};

/// The checks this area registers (`crate::all()` runs every area's), in the order their findings tie.
pub(crate) const CHECKS: &[super::BuiltinCheck] = &[&OverlappingIndexCheck, &OverIndexedCheck, &ScanHeavyCheck];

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
