use crate::{EngineAccess, EngineRefusal, JobsReport, Result, SnapshotDraft as Snapshot};

/// Keep same-owner interpretation failures as recorded coverage gaps before opening the Kit scan.
pub(super) fn explain(
    snapshot: &mut Snapshot,
    access: EngineAccess,
    roster: &crate::Roster,
) -> Result<Option<JobsReport>> {
    let Some(read) = snapshot.jobs_fact() else { return Ok(None) };
    access.require_owner(read.engine())?;
    let source = crate::analysis::jobs::primary_source(read).ok_or(EngineRefusal::InvalidSource)?;
    let declaration = crate::native_spec(access.resolved()).jobs_declaration().ok_or(EngineRefusal::InvalidSource)?;
    if !declaration.owns(&access.id(), source) {
        return Err(EngineRefusal::InvalidSource.into());
    }
    let report = crate::analysis::jobs::explain_snapshot(snapshot, access, roster)
        .and_then(|report| report.ok_or_else(crate::analysis::jobs::invalid));
    Ok(super::admit_explanation(snapshot, source.into(), crate::message!("view.jobs.invalid"), report))
}
