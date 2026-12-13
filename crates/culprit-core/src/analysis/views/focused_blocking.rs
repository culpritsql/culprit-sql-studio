//! Presentation of the existing native Activity/graph evidence, without another blocking classifier.

use crate::{BlockingReport, telemetry::*};
use culprit_checks::views::focused_blocking::{metadata_queue, output_retention};
use culprit_model::{EngineId, ResolvedEngine, Result, Roster, locate_error, t};
use culprit_model::{coverage::SourceState, engine_access::EngineAccess};
use culprit_model::{
    error_detail::CollectionStop,
    identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership},
};
use culprit_model::{
    i18n::{MessageValue, ReportText},
    message,
};
use culprit_protocol::{
    ActivitySnapshotDescription, ActivityWaitOwner, BlockingObservation, TransactionWaitOwner,
    activity::BlockingClosureStatus,
};

pub fn explain_in(
    source: &CollectionDescription,
    rows: &[ActivityFrameRow<'_>],
    read_complete: bool,
    owner: ResolvedEngine,
) -> Result<BlockingReport> {
    explain_with(
        source,
        rows,
        read_complete,
        |id| {
            EngineAccess::admitted(owner).require_owner(id)?;
            Ok(owner)
        },
        |rows| ActivityEvidence::blocking_observations_for_engine(rows, &source.target.engine()),
    )
}

/// Resolve the source owner after the focused frame and request membership are validated.
pub fn explain_in_roster(
    source: &CollectionDescription,
    rows: &[ActivityFrameRow<'_>],
    read_complete: bool,
    roster: &Roster,
) -> Result<BlockingReport> {
    explain_with(
        source,
        rows,
        read_complete,
        |id| {
            roster.admit_value(source)?;
            for row in rows {
                roster.admit_value(&FocusedActivityOwner { engine: id.clone(), observation: row.observation })?;
            }
            roster.require(&id)
        },
        |rows| ActivityEvidence::blocking_observations_for_engine(rows, &source.target.engine()),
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
) -> Result<(&'a ActivitySnapshotDescription, &'a ActivityBlockingFocusResult)> {
    validate_activity_owners(source.target.engine(), frame)?;
    if let Some((snapshot, result)) = source.observation.focused_blocking_result()
        && frame.accepts_focused_blocking(result)
    {
        Ok((snapshot, result))
    } else if let Some((snapshot, _, result)) = source.metadata_lock_context()
        && result.accepts_frame(frame)
    {
        Ok((snapshot, &result.request))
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

fn explain_with(
    source: &CollectionDescription,
    rows: &[ActivityFrameRow<'_>],
    read_complete: bool,
    resolve_owner: impl FnOnce(EngineId) -> Result<ResolvedEngine>,
    relationships_from: impl FnOnce(&[ActivityObservation]) -> Result<Vec<BlockingObservation>>,
) -> Result<BlockingReport> {
    let frame = ActivityFrameEvidence::new(source, rows, read_complete)?;
    let (snapshot, result) = focused_membership(source, &frame)?;
    let owner = resolve_owner(source.target.engine())?;
    let observations = rows.iter().map(|row| row.observation.clone()).collect::<Vec<_>>();
    let relationships = relationships_from(&observations)?;
    let blocking = crate::blocking::analyze_activity_in(&frame, owner)?.map(Box::new);
    let maintenance = super::maintenance::explain_in(source, rows, read_complete, owner)?;
    let metadata_queue = metadata_queue::report(crate::blocking::metadata_queue(&frame)?);
    let output_retention = output_retention::report(crate::blocking::output_blocking_in(&frame, owner)?);
    let mut limitations = vec![
        ReportText::from(message!("view.blocking.limit.point")),
        ReportText::from(message!("view.blocking.limit.session")),
        ReportText::from(message!("view.blocking.limit.population")),
    ];
    if result.binding == FocusedRequestBinding::UnverifiedOriginalScope {
        limitations.push(ReportText::from(message!("view.blocking.limit.original_scope")));
    }
    if !frame.context().has_qualified_local_owner() {
        limitations.push(ReportText::from(message!("view.blocking.limit.current_scope")));
    }
    if !read_complete {
        limitations.push(ReportText::from(message!("view.blocking.limit.read")));
    }
    if snapshot.coverage.error_code == Some(culprit_model::error::ErrorCode::PermissionDenied) {
        limitations.push(ReportText::from(message!("view.blocking.limit.visibility")));
    }
    if result.closure.is_limited() {
        limitations.push(ReportText::from(message!(
            "view.blocking.limit.bounds",
            lookups = MessageValue::Digits(result.closure.max_lookups.to_string()),
            depth = MessageValue::Digits(result.closure.max_depth.to_string()),
            participants = MessageValue::Digits(result.closure.max_participants.to_string())
        )));
    }
    if relationships.iter().any(|edge| !edge.owner_observed) {
        limitations.push(ReportText::from(message!("view.blocking.limit.owner_context")));
    }
    if relationships.iter().any(BlockingObservation::reports_waiter_session_id) {
        limitations.push(ReportText::from(message!("view.blocking.limit.self_session")));
    }
    if relationships.iter().any(|edge| matches!(&edge.owner, ActivityWaitOwner::Transaction { owner: TransactionWaitOwner::Prepared, native_id } if native_id == "0")) {
        limitations.push(ReportText::from(message!("view.blocking.limit.prepared")));
    }
    if matches!(result.request_end, BlockingRequestState::Changed | BlockingRequestState::Missing) {
        limitations.push(ReportText::from(message!("view.blocking.limit.request_end")));
    }
    let maintenance_progress = if frame.row(&result.focus.original.key).is_some() {
        crate::analysis::views::maintenance_progress::blocking_entry(source)?.map(Box::new)
    } else {
        None
    };
    if maintenance_progress.is_some() {
        limitations.push(ReportText::from(message!("view.maintenance_progress.limit.point")));
        limitations.push(ReportText::from(message!("view.maintenance_progress.limit.cause")));
    }
    Ok(BlockingReport {
        source: source.source.clone(),
        context: frame.context(),
        source_state: if !read_complete
            && matches!(snapshot.coverage.state, SourceState::Collected | SourceState::Empty)
        {
            SourceState::Partial
        } else {
            snapshot.coverage.state
        },
        source_reason: snapshot.coverage.stopped.map(|stop| stop.error().message),
        read_complete,
        native_rows: snapshot.native_rows,
        observed_rows: rows.len() as u32,
        maintenance_progress,
        metadata_queue,
        output_retention,
        original: result.focus.parent.clone(),
        binding: result.binding,
        membership: result.membership,
        request_end: result.request_end,
        closure: result.closure.clone(),
        summary: summary(result, rows.len(), snapshot.observations, relationships.len()),
        relationships,
        blocking,
        maintenance: (maintenance.maintenance_observations > 0).then(|| Box::new(maintenance)),
        title: t!("view.blocking.title"),
        limitations,
        investigation: ReportText::from(message!("view.blocking.investigation")),
        verify: ReportText::from(message!("view.blocking.verify")),
    })
}

fn summary(result: &ActivityBlockingFocusResult, observed: usize, native: u32, edges: usize) -> ReportText {
    match result.binding {
        FocusedRequestBinding::ParticipantMissing => ReportText::from(message!("view.blocking.summary.missing")),
        FocusedRequestBinding::ParticipantChanged => ReportText::from(message!("view.blocking.summary.changed")),
        _ if observed != native as usize => ReportText::from(message!("view.blocking.summary.read_gap")),
        _ => match result.membership {
            FocusedRequestMembership::Unavailable => ReportText::from(message!("view.blocking.summary.unavailable")),
            FocusedRequestMembership::NotObserved => ReportText::from(message!("view.blocking.summary.not_observed")),
            FocusedRequestMembership::Observed if result.closure.status == BlockingClosureStatus::NotRead => {
                ReportText::from(message!("view.blocking.summary.not_read"))
            }
            FocusedRequestMembership::Observed if edges == 0 => {
                ReportText::from(message!("view.blocking.summary.no_relationships"))
            }
            FocusedRequestMembership::Observed => ReportText::from(message!(
                "view.blocking.summary.observed",
                n = edges,
                count = MessageValue::Digits(edges.to_string())
            )),
        },
    }
}

#[cfg(test)]
pub(crate) mod tests;
