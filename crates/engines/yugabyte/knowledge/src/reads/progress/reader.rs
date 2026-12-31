//! One held local YSQL reader brackets actor, progress and native member/process metadata.
use super::index;
use crate::maintenance_progress::YsqlMaintenanceProgressObservation;
use crate::reads::native::{self, metadata};
use crate::{
    activity::local,
    family::{activity_point::BackendPoint, rights::ALL_STATS},
};
use culprit_model::{
    Error, ErrorCode, Result, SourceFailure, StateSourceCoverage,
    coverage::WhyPartial,
    identity::{FocusedRequestBinding, FocusedRequestMembership},
};
use culprit_protocol::text_query::NoticeRead;
use culprit_protocol::{
    CollectionBudget, CollectionStop, NativeReadContext, SourcePartition,
    request_work::{FocusedRequestOutcome, FocusedRequestRead, RequestOrigin},
};

pub fn validate_origin(focus: RequestOrigin<'_>) -> Result<(&str, u32)> {
    if focus.target.engine() != culprit_yugabyte_portable::ID {
        return Err(native::invalid());
    }
    let (node, pid) = focus.actor.session.id.split_once('/').ok_or_else(native::invalid)?;
    let pid = pid.parse::<u32>().ok().filter(|pid| *pid > 0 && *pid <= i32::MAX as u32).ok_or_else(native::invalid)?;

    if crate::activity::node_id(node).as_deref() != Some(node) {
        return Err(native::invalid());
    }
    Ok((node, pid))
}

pub async fn capture(
    reader: &mut impl NoticeRead,
    host: &str,
    port: u16,
    focus: RequestOrigin<'_>,
    budget: &CollectionBudget,
) -> Result<FocusedRequestRead<YsqlMaintenanceProgressObservation>> {
    let (node, pid) = validate_origin(focus)?;
    let notices = reader.notices();
    let before = metadata::read(reader, host, port).await?;
    if node != before.named()?.node {
        // A local progress view cannot authenticate a remote gv$ participant using this node's process epoch.
        return Err(CollectionStop::SourceUnavailable.error());
    }
    let initial = before.named()?.completed_action_context(&before).ok_or_else(native::invalid)?;
    validate_source(focus, &initial)?;
    let first = actor(reader, &before, pid, budget).await?;
    let binding = if !focus.matches_scope(&initial) {
        FocusedRequestBinding::UnverifiedOriginalScope
    } else {
        match &first {
            None => FocusedRequestBinding::ParticipantMissing,
            Some(row) if matches_actor(row, focus) => FocusedRequestBinding::Matched,
            Some(_) => FocusedRequestBinding::ParticipantChanged,
        }
    };
    let mut observations = Vec::new();
    let mut membership = FocusedRequestMembership::NotObserved;
    let mut unavailable = None;
    if first.as_ref().is_some_and(|row| matches_actor(row, focus)) {
        match index::read(reader, before.probe.own_node(), before.probe.oid, node, focus.actor).await {
            Ok(Some(point)) => {
                observations.push(point);
                membership = FocusedRequestMembership::Observed;
            }
            Ok(None) => {}
            Err(error) if optional(&error) => {
                unavailable = Some(SourceFailure::of(&error, ALL_STATS));
                membership = FocusedRequestMembership::Unavailable;
            }
            Err(error) => return Err(error),
        }
    }
    let last = actor(reader, &before, pid, budget).await?;
    if !same_actor(first.as_ref(), last.as_ref()) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let after = metadata::read(reader, host, port).await?;
    let context = before.completed_action_context(&after).ok_or_else(|| CollectionStop::SourceChanged.error())?;
    if reader.notices() != notices {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    let coverage = match unavailable {
        Some(failure) => StateSourceCoverage::unavailable(index::SOURCE.into(), failure, None),
        None => {
            let why = match binding {
                FocusedRequestBinding::ParticipantMissing | FocusedRequestBinding::ParticipantChanged => {
                    WhyPartial::RequestsGone
                }
                _ => WhyPartial::OnlyAsked,
            };
            StateSourceCoverage::partial(index::SOURCE.into(), observations.len() as u32, why)
        }
    };
    Ok(FocusedRequestRead { coverage, outcome: FocusedRequestOutcome { binding, membership }, context, observations })
}

fn validate_source(focus: RequestOrigin<'_>, context: &NativeReadContext) -> Result<()> {
    if focus.target.telemetry_id()? != context.target.telemetry_id()?
        || *focus.partition != SourcePartition::Target && !focus.matches_scope(context)
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(())
}

async fn actor(
    reader: &mut impl NoticeRead,
    metadata: &metadata::Metadata,
    pid: u32,
    budget: &CollectionBudget,
) -> Result<Option<BackendPoint>> {
    let sql = crate::activity::target_query(pid);
    let read_session = &mut *reader;
    let frame = local::acquire(
        &metadata.probe.oid.to_string(),
        &metadata.node,
        budget.max_snapshot_rows as usize,
        |cap| async move { read_session.query(&sql, cap).await },
    )
    .await?;
    let Some(row) = frame.require_complete()?.rows.into_iter().next() else { return Ok(None) };
    row.map(Some).ok_or_else(|| Error::new(ErrorCode::PermissionDenied, culprit_model::t!("collection.invalid_source")))
}

fn matches_actor(row: &BackendPoint, focus: RequestOrigin<'_>) -> bool {
    &row.key == focus.actor && row.statement_identity.as_ref() == focus.statement_identity
}

fn same_actor(first: Option<&BackendPoint>, last: Option<&BackendPoint>) -> bool {
    match (first, last) {
        (None, None) => true,
        (Some(first), Some(last)) => first.key == last.key && first.statement_identity == last.statement_identity,
        _ => false,
    }
}

fn optional(error: &Error) -> bool {
    error.detail.is_none() && matches!(error.code, ErrorCode::PermissionDenied | ErrorCode::Unsupported)
}
