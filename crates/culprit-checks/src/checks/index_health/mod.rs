//! Index-set shape: indexes that overlap a better-used one, tables carrying many indexes under heavy writes, and tables
//! read in full over and over. Every engine where the statistics exist.

use culprit_core::{
    Capability, Category, CheckInfo, Confidence, Finding, Fix, IndexStat, Metric, QueryStat, Severity, Snapshot,
    SubjectKind, Unit, format,
};

use crate::indexes::{
    backs_foreign_key, is_unused, measured_writes, redundant_indexes, same_keys, scan_groups_in, too_new,
};
use culprit_core::Check;

use crate::support::*;

mod over_indexed;
mod overlapping_index;
mod scan_heavy;

pub use over_indexed::*;
pub use overlapping_index::*;
pub use scan_heavy::*;

/// The checks this area registers (`crate::all()` runs every area's), in the order their findings tie.
pub(crate) const CHECKS: &[&dyn Check] = &[&OverlappingIndexCheck, &OverIndexedCheck, &ScanHeavyCheck];

/// Reversible first step: SQL Server disables, MySQL makes invisible, MariaDB ignores (10.6+), Postgres can only drop
/// (keep the definition). An index that is already disabled, hidden or invalid is ready to drop.
pub(crate) fn hide_index_sql(snapshot: &Snapshot, i: &IndexStat) -> String {
    hide_index_sql_for(snapshot, i, snapshot.server.engine.spec())
}

pub(crate) fn hide_index_sql_in(snapshot: &Snapshot, i: &IndexStat, access: culprit_core::EngineAccess) -> String {
    hide_index_sql_for(snapshot, i, access.profile())
}

fn hide_index_sql_for(snapshot: &Snapshot, i: &IndexStat, profile: &culprit_core::Profile) -> String {
    if !i.is_disabled
        && let Some(sql) = profile.hide_index(profile.server_policy(&snapshot.server), &i.schema, &i.table, &i.name)
    {
        return sql;
    }
    let kind = snapshot.table(&i.schema, &i.table).and_then(|t| t.kind.as_deref());
    profile.table_dialect(kind).drop_index(&i.schema, &i.table, &i.name)
}
