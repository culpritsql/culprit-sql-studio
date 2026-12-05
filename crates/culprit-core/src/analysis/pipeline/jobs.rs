use crate::{EngineAccess, JobsReport, Result, SnapshotDraft as Snapshot};

/// Keep same-owner interpretation failures as recorded coverage gaps before opening the Kit scan.
pub(super) fn explain(
    snapshot: &mut Snapshot,
    access: EngineAccess,
    roster: &crate::Roster,
) -> Result<Option<JobsReport>> {
    let Some(read) = crate::analysis::jobs::snapshot_read(snapshot, access, roster)? else { return Ok(None) };
    let source = read.source;
    let report = read.explain();
    Ok(super::admit_explanation(snapshot, source.into(), crate::message!("view.jobs.invalid"), report))
}
