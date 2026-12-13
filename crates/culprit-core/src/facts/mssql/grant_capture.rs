//! Qualify the retained parent before a grant lookup, and bind its exact native participant closure on return.

use crate::telemetry::NativeDataset;
use crate::telemetry::RequestFocusPolicy;
use crate::telemetry::SnapshotInput;
use culprit_mssql::request_work::participant::MssqlRequestFocus;
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::focus::{FocusSourceState, RequestMemoryMembership};

use super::bind_execution_grant;
use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::{coverage::StateSourceCoverage, error_detail::CollectionStop, time::SourceContinuity};
use culprit_mssql::request_work::memory::{
    NativeExecutionGrant,
    capture::{GrantLookup, GrantParticipants, GrantRead},
};
use culprit_protocol::{LocalResourceReadScope, SourcePartition};

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

pub fn grant_lookup(focus: &ActivityRequestFocus, execution: Option<&LocalResourceReadScope>) -> Result<GrantLookup> {
    if !focus.is_request_memory_focus()
        || focus.source != crate::source_id::SESSIONS
        || focus.target.engine() != culprit_mssql::ID
        || focus.database_writable.is_none()
        || execution.is_some() && !focus.is_output_memory_focus()
    {
        return Err(invalid());
    }
    Ok(GrantLookup {
        origin: focus.request_origin().into_owned(),
        epoch: focus.epoch.clone(),
        execution: execution.cloned(),
    })
}

pub fn grant_request(request: &CollectionRequest) -> Result<Option<GrantLookup>> {
    request.validate()?;
    request.subject.require_database()?;
    match &request.selection {
        CollectionSelection::Snapshot {
            dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory)),
            input,
        } => match input {
            None => Ok(None),
            Some(SnapshotInput::Focused { focus: SnapshotSelectionFocus::Request(focus), partition: None }) => {
                grant_lookup(focus, None).map(Some)
            }
            _ => Err(invalid()),
        },
        CollectionSelection::SourceRead { focus, execution } => {
            let SourceReadExecutionScope::Local(scope) = execution.as_ref() else {
                return Err(invalid());
            };
            if !execution.matches_target(&focus.target) {
                return Err(invalid());
            }
            let parent = focus.output_request().ok_or_else(invalid)?;
            grant_lookup(parent, Some(scope)).map(Some)
        }
        _ => Err(invalid()),
    }
}

pub fn bind_grant_participants(
    focus: &ActivityRequestFocus,
    from: &str,
    until: &str,
    participants: GrantParticipants,
    grants: &[NativeExecutionGrant],
) -> Result<ActivityRequestMemoryFocusResult> {
    let (membership, subject, resource, peers) = match participants {
        GrantParticipants::Observed { subject, resource, peers } => {
            (RequestMemoryMembership::Observed, Some(subject), resource, peers)
        }
        GrantParticipants::Unverified => (RequestMemoryMembership::Unverified, None, None, Vec::new()),
        GrantParticipants::NotObserved => (RequestMemoryMembership::NotObserved, None, None, Vec::new()),
    };
    let result = ActivityRequestMemoryFocusResult {
        focus: focus.clone(),
        observed_from: from.into(),
        observed_until: until.into(),
        source: FocusSourceState::Matched,
        membership,
        subject,
        resource,
        peers,
    };
    result.matches_observations(grants).then_some(result).ok_or_else(invalid)
}

fn bind_grant_read(read: GrantRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let GrantRead { context, complete_scope, participants, grants } = read;
    let source = crate::source_id::CURRENT_REQUEST_MEMORY;
    let records = u32::try_from(grants.len()).map_err(|_| invalid())?;
    let snapshot = StateSnapshotDescription {
        dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory)),
        observed_from: context.observed_from.clone(),
        observed_until: context.observed_until.clone(),
        records,
        sources: vec![StateSourceCoverage::observed(source.into(), records, complete_scope)],
    };
    let mut partition = context.partition.clone();
    let observation = match (&request.selection, participants) {
        (CollectionSelection::Snapshot { input: None, .. }, None) => SourceObservation::plain_snapshot(snapshot),
        (
            CollectionSelection::Snapshot {
                input: Some(SnapshotInput::Focused { focus: SnapshotSelectionFocus::Request(parent), .. }),
                ..
            },
            Some(participants),
        ) => {
            let result = bind_grant_participants(
                parent,
                &context.observed_from,
                &context.observed_until,
                participants,
                &grants,
            )?;
            crate::facts::mssql::focused_request_memory(snapshot, Box::new(result))
        }
        (CollectionSelection::SourceRead { focus, execution }, Some(participants)) => {
            if !execution.matches_context(&context) {
                return Err(CollectionStop::SourceChanged.error());
            }
            bind_grant_participants(
                focus.output_request().ok_or_else(invalid)?,
                &context.observed_from,
                &context.observed_until,
                participants,
                &grants,
            )?;
            partition = SourcePartition::Target;
            SourceObservation::source_read(snapshot, focus.question, focus.key()?, Box::new(context.clone()))
        }
        _ => return Err(invalid()),
    };
    let description = CollectionDescription {
        target: context.target,
        partition,
        source: source.into(),
        continuity: SourceContinuity::Unverified,
        observation,
    };
    let records = grants
        .into_iter()
        .map(bind_execution_grant)
        .map(|grant| {
            Ok(TelemetryRecord::Operational(crate::Observation::engine_sample(
                source,
                grant.key()?,
                super::MssqlFact::ExecutionGrant(Box::new(grant)).into(),
            )))
        })
        .collect::<Result<_>>()?;
    Ok(FrozenObservation { description, records })
}

pub fn bind_grant_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = GrantRead, Work = SourceReadMetrics>>,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<GrantRead, SourceReadMetrics>>> {
    FrozenSource::new(BoundFrozenReader::new(reader, bind_grant_read), request)
}
