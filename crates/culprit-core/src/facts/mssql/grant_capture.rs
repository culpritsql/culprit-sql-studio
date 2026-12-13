//! Qualify the retained parent before a grant lookup, and bind its exact native participant closure on return.

use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_mssql_portable::capture::{MssqlDataset, MssqlQuestion};

use super::bind_execution_grant;
use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::{NativeDataset, SnapshotInput, *},
};
use culprit_model::error::Result;
use culprit_model::{error_detail::CollectionStop, time::SourceContinuity};
use culprit_mssql::request_work::memory::capture::{GrantLookup, GrantRead};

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
    let coverage = read.coverage()?;
    let GrantRead { context, participants, grants, .. } = read;
    let description = match &request.selection {
        CollectionSelection::Snapshot {
            dataset: dataset @ SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory)),
            input,
        } => {
            let snapshot = StateSnapshotDescription::single_source(*dataset, &context, coverage)?;
            let observation = match (input, participants) {
                (None, None) => SourceObservation::plain_snapshot(snapshot),
                (
                    Some(SnapshotInput::Focused { focus: SnapshotSelectionFocus::Request(parent), .. }),
                    Some(participants),
                ) => {
                    let result = participants.bind(parent, &context, &grants)?;
                    super::focused_request_memory(snapshot, Box::new(result))
                }
                _ => return Err(invalid()),
            };
            CollectionDescription {
                target: context.target,
                partition: context.partition,
                source: crate::source_id::CURRENT_REQUEST_MEMORY.into(),
                continuity: SourceContinuity::Unverified,
                observation,
            }
        }
        CollectionSelection::SourceRead { focus, execution } => {
            if !execution.matches_context(&context) {
                return Err(CollectionStop::SourceChanged.error());
            }
            participants.ok_or_else(invalid)?.bind(focus.output_request().ok_or_else(invalid)?, &context, &grants)?;
            focus.snapshot_description(
                SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention),
                context,
                coverage,
            )?
        }
        _ => return Err(invalid()),
    };
    let records = grants
        .into_iter()
        .map(bind_execution_grant)
        .map(|grant| {
            super::operational_capture::native_sample(
                &description.source,
                super::MssqlFact::ExecutionGrant(Box::new(grant)),
            )
            .map(TelemetryRecord::Operational)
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
