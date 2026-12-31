//! Qualify the retained parent before a grant lookup, and bind its exact native participant closure on return.

use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql_portable::capture::MssqlQuestion;

use super::CaptureBinding;
use crate::mssql::telemetry::{NativeDataset, SnapshotInput, *};
use culprit_core::read_adapter::FrozenObservation;
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::{
    activity::reads::{census_scope::CensusScope, held::telemetry::resources::GrantRequest},
    request_work::memory::capture::{GrantLookup, GrantRead},
};

const QUESTION: SourceReadQuestion = SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention);

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

pub(crate) fn bind_execution_grant(
    grant: culprit_mssql::request_work::memory::NativeExecutionGrant,
) -> ExecutionGrantObservation {
    grant.map_request(super::bind_activity_point)
}

impl CaptureBinding for GrantRequest {
    type Frame = GrantRead;
    const ENVELOPE_BYTES: Option<usize> = None;

    fn admit(request: &CollectionRequest) -> Result<Self> {
        let about = |lookup: Result<GrantLookup>| lookup.map(Box::new).map(Self::About);
        match &request.selection {
            CollectionSelection::Snapshot {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory)),
                input,
            } => match input {
                None => Ok(Self::Everybody(CensusScope::from_subject(&request.subject)?)),
                Some(SnapshotInput::Focused { focus, partition: None })
                    if focus.participant().was_seen_in(&request.subject) =>
                {
                    about(GrantLookup::for_request(focus.participant(), focus.others(), None))
                }
                _ => Err(invalid()),
            },
            CollectionSelection::SourceRead { .. } => {
                let (focus, scope) = request.selection.selected_read(QUESTION)?;
                about(GrantLookup::for_request(focus.output_request().ok_or_else(invalid)?, None, Some(scope)))
            }
            _ => Err(invalid()),
        }
    }

    fn bind(read: GrantRead, request: &CollectionRequest) -> Result<FrozenObservation> {
        let coverage = read.coverage()?;
        let GrantRead { context, participants, grants, texts, .. } = read;
        let description = match &request.selection {
            CollectionSelection::Snapshot {
                dataset: dataset @ SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory)),
                input,
            } => {
                let snapshot = StateSnapshotDescription::single_source(*dataset, &context, coverage)?;
                let observation = match (input, participants) {
                    (None, None) => SourceObservation::plain_snapshot(snapshot),
                    (Some(SnapshotInput::Focused { focus, .. }), Some(participants)) => {
                        let result = participants.bind(focus.participant(), &context, &grants)?;
                        super::focused_request_memory(snapshot, Box::new(result.with_texts(texts, focus.others())))
                    }
                    _ => return Err(invalid()),
                };
                CollectionDescription::of_read(
                    context.target,
                    context.partition,
                    culprit_core::source_id::CURRENT_REQUEST_MEMORY,
                    observation,
                )
            }
            CollectionSelection::SourceRead { .. } => {
                let focus = request.selection.captured_read(&context, coverage.hidden_start.as_deref())?;
                participants.ok_or_else(invalid)?.bind(
                    focus.output_request().ok_or_else(invalid)?,
                    &context,
                    &grants,
                )?;
                culprit_core::adapter_capture::read_description(focus, QUESTION, context, coverage)?
            }
            _ => return Err(invalid()),
        };
        let records = grants
            .into_iter()
            .map(bind_execution_grant)
            .map(|grant| {
                super::operational::native_sample(
                    &description.source,
                    super::MssqlFact::ExecutionGrant(Box::new(grant)),
                )
                .map(TelemetryRecord::Operational)
            })
            .collect::<Result<_>>()?;
        Ok(FrozenObservation { description, records })
    }
}
