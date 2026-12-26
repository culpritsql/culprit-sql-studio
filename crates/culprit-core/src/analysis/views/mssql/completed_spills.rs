//! Bind completed-spill runtime and definition receipts to the owner's pure interpreter.
use crate::telemetry::{CachedRuntimeRead, CollectionDescription};
use culprit_model::{Result, locate_error};
use culprit_mssql::plan_cache::runtime::spills_report::{self as owner, CompletedSpillReport, explain_read, invalid};

#[cfg(test)]
pub(crate) mod tests;

pub type CompletedSpillRecord<'a> = owner::binding::SpillRecord<'a, CollectionDescription>;
pub type CompletedSpillEvidence<'a> = owner::binding::SpillEvidence<'a, CollectionDescription>;

/// The read in this scan, and whether nobody knows if it is about the same database.
///
/// An independent captured entry may be displayed under unknown scan identity, with an explicit limit.
/// A known database/engine/endpoint/incarnation conflict cannot borrow the scan's namespace.
pub fn read_of(snapshot: &crate::SnapshotDraft) -> Result<Option<(&CachedRuntimeRead, bool)>> {
    let Some(read) = culprit_mssql::facts::scan::cached_runtime(snapshot) else { return Ok(None) };
    let target = &read.description.target;
    let unknown = match read.is_captured() {
        true => snapshot.matches_captured_database(target).then_some(false),
        false => snapshot.compare_target_namespace(target).unknown_unless_refused(),
    };
    Ok(Some((read, unknown.ok_or_else(|| locate_error!(invalid()))?)))
}

pub fn explain_snapshot(snapshot: &crate::SnapshotDraft) -> Result<Option<CompletedSpillReport>> {
    let Some((read, unknown)) = read_of(snapshot)? else { return Ok(None) };
    let mut report = explain_read(read)?;
    if unknown {
        owner::append_namespace_limitation(&mut report.limitations);
    }
    Ok(Some(report))
}
