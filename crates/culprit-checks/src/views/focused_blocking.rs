//! Presentation of the existing native Activity/graph evidence, without another blocking classifier.
mod metadata_queue;
mod output_retention;
use culprit_core::{
    BlockingReport, EngineAccess, EngineId, ResolvedEngine, Result, Roster, SourceState, format, locate_error, t,
    telemetry::*,
};

pub fn explain(
    source: &CollectionDescription,
    rows: &[ActivityFrameRow<'_>],
    read_complete: bool,
) -> Result<BlockingReport> {
    explain_with(source, rows, read_complete, |_| Ok(None), ActivityEvidence::blocking_observations)
}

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
            Ok(Some(owner))
        },
        ActivityEvidence::blocking_observations,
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
                roster.admit_value(&FocusedActivityOwner { engine: id, observation: row.observation })?;
            }
            roster.require(&id).map(Some)
        },
        ActivityEvidence::blocking_observations,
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
        && result.accepts_frame(frame)
    {
        Ok((snapshot, result))
    } else if let Some((snapshot, _, result)) = source.observation.metadata_lock_context()
        && result.accepts_frame(frame)
    {
        Ok((snapshot, &result.request))
    } else {
        Err(locate_error!(CollectionStop::InvalidPage.error()))
    }
}

#[derive(culprit_core::EngineOwners)]
#[engine_owners(api = culprit_core, owner = Self::engine)]
struct FocusedActivityOwner<'a> {
    engine: EngineId,
    observation: &'a ActivityObservation,
}

impl FocusedActivityOwner<'_> {
    fn engine(&self) -> Option<EngineId> {
        Some(self.engine)
    }
}

fn validate_activity_owners(engine: EngineId, frame: &ActivityFrameEvidence<'_>) -> Result<()> {
    for row in frame.rows() {
        let bound = FocusedActivityOwner { engine, observation: row.observation };
        culprit_core::OwnerVisitor::walk(&bound, &mut |id| *id == engine)
            .map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?;
    }
    Ok(())
}

fn explain_with(
    source: &CollectionDescription,
    rows: &[ActivityFrameRow<'_>],
    read_complete: bool,
    resolve_owner: impl FnOnce(EngineId) -> Result<Option<ResolvedEngine>>,
    relationships_from: impl FnOnce(&[ActivityObservation]) -> Result<Vec<BlockingObservation>>,
) -> Result<BlockingReport> {
    let frame = ActivityFrameEvidence::new(source, rows, read_complete)?;
    let (snapshot, result) = focused_membership(source, &frame)?;
    let owner = resolve_owner(source.target.engine())?;
    let observations = rows.iter().map(|row| row.observation.clone()).collect::<Vec<_>>();
    let relationships = relationships_from(&observations)?;
    let blocking = match owner {
        Some(owner) => culprit_core::blocking::analyze_activity_in(&frame, owner)?,
        None => culprit_core::blocking::analyze_activity(&frame)?,
    }
    .map(Box::new);
    let maintenance = match owner {
        Some(owner) => super::maintenance::explain_in(source, rows, read_complete, owner)?,
        None => super::maintenance::explain(source, rows, read_complete)?,
    };
    let metadata_queue = metadata_queue::explain(&frame)?;
    let output_retention = output_retention::explain(&frame)?;
    let mut limitations =
        vec![t!("view.blocking.limit.point"), t!("view.blocking.limit.session"), t!("view.blocking.limit.population")];
    if result.binding == FocusedRequestBinding::UnverifiedOriginalScope {
        limitations.push(t!("view.blocking.limit.original_scope"));
    }
    if !frame.context().has_qualified_local_owner() {
        limitations.push(t!("view.blocking.limit.current_scope"));
    }
    if !read_complete {
        limitations.push(t!("view.blocking.limit.read"));
    }
    if snapshot.coverage.error_code == Some(culprit_core::ErrorCode::PermissionDenied) {
        limitations.push(t!("view.blocking.limit.visibility"));
    }
    if result.closure.is_limited() {
        limitations.push(t!(
            "view.blocking.limit.bounds",
            lookups = format::digits(result.closure.max_lookups.to_string()),
            depth = format::digits(result.closure.max_depth.to_string()),
            participants = format::digits(result.closure.max_participants.to_string())
        ));
    }
    if relationships.iter().any(|edge| !edge.owner_observed) {
        limitations.push(t!("view.blocking.limit.owner_context"));
    }
    if relationships.iter().any(BlockingObservation::reports_waiter_session_id) {
        limitations.push(t!("view.blocking.limit.self_session"));
    }
    if relationships.iter().any(|edge| matches!(&edge.owner, ActivityWaitOwner::Transaction { owner: TransactionWaitOwner::Prepared, native_id } if native_id == "0")) {
        limitations.push(t!("view.blocking.limit.prepared"));
    }
    if matches!(result.request_end, BlockingRequestState::Changed | BlockingRequestState::Missing) {
        limitations.push(t!("view.blocking.limit.request_end"));
    }
    let maintenance_progress = if frame.row(&result.focus.original.key).is_some() {
        crate::views::postgres::maintenance_progress::blocking_entry(source)?.map(Box::new)
    } else {
        None
    };
    if maintenance_progress.is_some() {
        limitations.push(t!("view.maintenance_progress.limit.point"));
        limitations.push(t!("view.maintenance_progress.limit.cause"));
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
        investigation: t!("view.blocking.investigation"),
        verify: t!("view.blocking.verify"),
    })
}

fn summary(result: &ActivityBlockingFocusResult, observed: usize, native: u32, edges: usize) -> String {
    match result.binding {
        FocusedRequestBinding::ParticipantMissing => t!("view.blocking.summary.missing"),
        FocusedRequestBinding::ParticipantChanged => t!("view.blocking.summary.changed"),
        _ if observed != native as usize => t!("view.blocking.summary.read_gap"),
        _ => match result.membership {
            FocusedRequestMembership::Unavailable => t!("view.blocking.summary.unavailable"),
            FocusedRequestMembership::NotObserved => t!("view.blocking.summary.not_observed"),
            FocusedRequestMembership::Observed if result.closure.status == BlockingClosureStatus::NotRead => {
                t!("view.blocking.summary.not_read")
            }
            FocusedRequestMembership::Observed if edges == 0 => t!("view.blocking.summary.no_relationships"),
            FocusedRequestMembership::Observed => {
                t!("view.blocking.summary.observed", n = edges, count = format::digits(edges.to_string()))
            }
        },
    }
}

#[cfg(test)]
pub(crate) mod tests;
