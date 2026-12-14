//! Qualify the retained parent before a grant lookup, and bind its exact native participant closure on return.

use culprit_mssql_portable::capture::{MssqlDataset, MssqlQuestion};

use super::bind_execution_grant;
use crate::{
    read_adapter::{FrozenBinding, FrozenObservation},
    telemetry::{NativeDataset, SnapshotInput, *},
};
use culprit_model::error::Result;
use culprit_model::{error_detail::CollectionStop, time::SourceContinuity};
use culprit_mssql::request_work::memory::capture::{GrantLookup, GrantRead};

const QUESTION: SourceReadQuestion = SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention);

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
        CollectionSelection::SourceRead { .. } => {
            let (focus, scope) = request.selection.local_read(QUESTION)?;
            GrantLookup::for_request(focus.output_request().ok_or_else(invalid)?, Some(scope)).map(Some)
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
        CollectionSelection::SourceRead { .. } => {
            let focus = request.selection.captured_read(&context)?;
            participants.ok_or_else(invalid)?.bind(focus.output_request().ok_or_else(invalid)?, &context, &grants)?;
            focus.snapshot_description(QUESTION, context, coverage)?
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

pub fn prepare_grant_capture(request: &CollectionRequest) -> Result<FrozenBinding<GrantRead>> {
    request.validate()?;
    Ok(FrozenBinding::new(request.clone(), bind_grant_read))
}
