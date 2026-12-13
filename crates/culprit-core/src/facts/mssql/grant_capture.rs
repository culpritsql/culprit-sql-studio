//! Qualify the retained parent before a grant lookup, and bind its exact native participant closure on return.

use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_mssql_portable::capture::MssqlDataset;

use super::bind_execution_grant;
use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::{NativeDataset, SnapshotInput, *},
};
use culprit_model::error::Result;
use culprit_model::{coverage::StateSourceCoverage, error_detail::CollectionStop, time::SourceContinuity};
use culprit_mssql::request_work::memory::capture::{GrantLookup, GrantRead};
use culprit_protocol::SourcePartition;

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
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
                GrantLookup::for_request(focus, None).map(Some)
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
            GrantLookup::for_request(parent, Some(scope)).map(Some)
        }
        _ => Err(invalid()),
    }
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
    let (target, partition, observation) = match (&request.selection, participants) {
        (CollectionSelection::Snapshot { input: None, .. }, None) => {
            (context.target, context.partition, SourceObservation::plain_snapshot(snapshot))
        }
        (
            CollectionSelection::Snapshot {
                input: Some(SnapshotInput::Focused { focus: SnapshotSelectionFocus::Request(parent), .. }),
                ..
            },
            Some(participants),
        ) => {
            let result = participants.bind(parent, &context, &grants)?;
            (context.target, context.partition, super::focused_request_memory(snapshot, Box::new(result)))
        }
        (CollectionSelection::SourceRead { focus, execution }, Some(participants)) => {
            if !execution.matches_context(&context) {
                return Err(CollectionStop::SourceChanged.error());
            }
            participants.bind(focus.output_request().ok_or_else(invalid)?, &context, &grants)?;
            (
                context.target.clone(),
                SourcePartition::Target,
                SourceObservation::source_read(snapshot, focus.question, focus.key()?, Box::new(context)),
            )
        }
        _ => return Err(invalid()),
    };
    let description = CollectionDescription {
        target,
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
