//! Index-set shape: indexes that overlap a better-used one, tables carrying many indexes under heavy writes, and tables
//! read in full over and over. Every engine where the statistics exist.

use crate::{Finding, IndexStat, QueryStat, SnapshotDraft as Snapshot};
use culprit_model::finding::{Category, CheckInfo, Confidence, SubjectKind};
use culprit_model::{Capability, Fix, Severity, Unit, format};

use crate::analysis::indexes::{backs_foreign_key, measured_writes, same_keys, scan_groups_in, too_new};

use crate::analysis::support::*;

mod over_indexed;
mod overlapping_index;
mod scan_heavy;

pub use over_indexed::*;
pub use overlapping_index::*;
pub use scan_heavy::*;

/// The checks this area registers (`crate::all()` runs every area's), in the order their findings tie.
pub(crate) const CHECKS: &[super::BuiltinCheck] = &{
    use super::BuiltinCheck::{Kit, Legacy};
    [Kit(&OverlappingIndexCheck), Kit(&OverIndexedCheck), Legacy(&ScanHeavyCheck)]
};

/// The operation selected by the admitted table dialect. Keep the role independent of the SQL's spelling.
pub(crate) struct IndexCleanup {
    pub sql: String,
    pub role: crate::FixActionKind,
}

pub(crate) fn shared_cleanup_role<'a>(
    actions: impl IntoIterator<Item = &'a IndexCleanup>,
) -> Option<crate::FixActionKind> {
    let mut actions = actions.into_iter();
    let role = actions.next()?.role;
    actions.all(|action| action.role == role).then_some(role)
}

/// Reversible first step: disable, hide or ignore where available, otherwise drop (keep the definition).
/// An index that is already disabled, hidden or invalid is ready to drop.
pub(crate) fn cleanup_sql(snapshot: &Snapshot, i: &IndexStat, access: crate::EngineAccess) -> IndexCleanup {
    let profile = access.profile();
    if !i.is_disabled
        && let Some(sql) = profile.hide_index(profile.server_policy(&snapshot.server), &i.schema, &i.table, &i.name)
    {
        return IndexCleanup { sql, role: crate::FixActionKind::AlterIndex };
    }
    IndexCleanup {
        sql: drop_index_for_snapshot_in(snapshot, &i.schema, &i.table, &i.name, profile),
        role: crate::FixActionKind::DropIndex,
    }
}

pub(crate) fn hide_index_sql_in(snapshot: &Snapshot, i: &IndexStat, access: crate::EngineAccess) -> String {
    cleanup_sql(snapshot, i, access).sql
}
