//! Admit a native closure once before binding graph, maintenance and lock evidence to its owner.
use crate::{BlockingReport, telemetry::*};
use culprit_checks::views::focused_blocking::{FocusedClosure, metadata_queue, output_retention};
use culprit_model::{
    EngineId, ResolvedEngine, Result, Roster, engine_access::EngineAccess, error_detail::CollectionStop, locate_error,
};
use culprit_protocol::BlockingObservation;

pub fn explain_in(
    source: &CollectionDescription,
    rows: &[ActivityFrameRow<'_>],
    read_complete: bool,
    owner: ResolvedEngine,
) -> Result<BlockingReport> {
    let frame = ActivityFrameEvidence::new(source, rows, read_complete)?;
    explain_with(
        &frame,
        rows,
        |id| {
            EngineAccess::admitted(owner).require_owner(id)?;
            Ok(owner)
        },
        ActivityEvidence::blocking_for_frame,
    )
}

/// Resolve the source owner after the focused frame and request membership are validated.
pub fn explain_in_roster(
    source: &CollectionDescription,
    rows: &[ActivityFrameRow<'_>],
    read_complete: bool,
    roster: &Roster,
) -> Result<BlockingReport> {
    report_and_frame(source, rows, read_complete, roster).map(|(report, _)| report)
}

/// Retained incidents bind each actor to this exact report population.
pub(crate) fn report_and_frame<'a>(
    source: &'a CollectionDescription,
    rows: &[ActivityFrameRow<'a>],
    read_complete: bool,
    roster: &Roster,
) -> Result<(BlockingReport, ActivityFrameEvidence<'a>)> {
    let frame = ActivityFrameEvidence::new(source, rows, read_complete)?;
    let report = explain_frame_in_roster(&frame, rows, roster)?;
    Ok((report, frame))
}

pub(super) fn explain_frame_in_roster<'a>(
    frame: &ActivityFrameEvidence<'a>,
    rows: &[ActivityFrameRow<'a>],
    roster: &Roster,
) -> Result<BlockingReport> {
    let source = frame.source();
    explain_with(
        frame,
        rows,
        |id| {
            roster.admit_value(source)?;
            for row in rows {
                roster.admit_value(&FocusedActivityOwner { engine: id.clone(), observation: row.observation })?;
            }
            roster.require(&id)
        },
        ActivityEvidence::blocking_for_frame,
    )
}

/// Verify exact focused membership before an enclosing reader admits the selected originals.
pub fn validate(source: &CollectionDescription, rows: &[ActivityFrameRow<'_>], read_complete: bool) -> Result<()> {
    let frame = ActivityFrameEvidence::new(source, rows, read_complete)?;
    focused_membership(source, &frame).map(|_| ())
}

fn focused_membership<'a>(
    source: &'a CollectionDescription,
    frame: &ActivityFrameEvidence<'_>,
) -> Result<&'a ActivityBlockingFocusResult> {
    validate_activity_owners(source.target.engine(), frame)?;
    if let Some((_, result)) = source.observation.focused_blocking_result()
        && frame.accepts_focused_blocking(result)
    {
        Ok(result)
    } else if let Some((_, _, result)) = source.metadata_lock_context()
        && result.accepts_frame(frame)
    {
        Ok(&result.request)
    } else {
        Err(locate_error!(CollectionStop::InvalidPage.error()))
    }
}

#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, owner = Self::engine)]
struct FocusedActivityOwner<'a> {
    engine: EngineId,
    observation: &'a ActivityObservation,
}

impl FocusedActivityOwner<'_> {
    fn engine(&self) -> Option<EngineId> {
        Some(self.engine.clone())
    }
}

fn validate_activity_owners(engine: EngineId, frame: &ActivityFrameEvidence<'_>) -> Result<()> {
    for row in frame.rows() {
        let bound = FocusedActivityOwner { engine: engine.clone(), observation: row.observation };
        culprit_model::OwnerVisitor::walk(&bound, &mut |id| *id == engine)
            .map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?;
    }
    Ok(())
}

fn explain_with<'a>(
    frame: &ActivityFrameEvidence<'a>,
    rows: &[ActivityFrameRow<'a>],
    resolve_owner: impl FnOnce(EngineId) -> Result<ResolvedEngine>,
    relationships_from: impl FnOnce(&ActivityFrameEvidence<'_>) -> Vec<BlockingObservation>,
) -> Result<BlockingReport> {
    let source = frame.source();
    let result = focused_membership(source, frame)?;
    let owner = resolve_owner(source.target.engine())?;
    let relationships = relationships_from(frame);
    let blocking = crate::blocking::analyze_activity_in(frame, owner)?.map(Box::new);
    let maintenance = super::maintenance::explain_frame(frame, rows)?;
    let metadata_queue = metadata_queue::report(crate::blocking::metadata_queue(frame)?);
    let output_retention = output_retention::report(crate::blocking::output_blocking_in(frame, owner)?);
    let maintenance_progress = if frame.row(&result.focus.original.key).is_some() {
        crate::analysis::views::maintenance_progress::blocking_entry(source)?.map(Box::new)
    } else {
        None
    };

    let closure = FocusedClosure { frame: super::activity_read(frame), result };
    closure.report(relationships, blocking, maintenance, maintenance_progress, metadata_queue, output_retention)
}

#[cfg(test)]
pub(crate) mod tests;
