//! Choose the native publication owner before projecting an authenticated observation.
use crate::telemetry::{CollectionDescription, SnapshotCaptureHeader, SourceObservation, SourceReadExecutionScope};
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::source_read::ReadQuestion;
use serde::Serialize;
use serde_json::Value;

pub fn observation(source: &CollectionDescription) -> Result<Value> {
    if let Some(context) =
        crate::retained_synthesis::collected_evidence::native_operations::selected_publication(source)
            .map_err(|error| DeliveryProblem::Integrity.error().with_diagnostic_from(&error))?
    {
        return serialize(context);
    }
    let value = &source.observation;
    if let SourceObservation::Snapshot { snapshot, header: Some(SnapshotCaptureHeader::SourceRead(header)), .. } = value
    {
        let question = value
            .source_read_question()
            .filter(|question| question.accepts_dataset(snapshot.dataset))
            .ok_or_else(|| {
                locate_error!(DeliveryProblem::Integrity.error(), "evidence.publication_context.source_read_question")
            })?;
        let execution_key = SourceReadExecutionScope::from_context(question, &header.execution)?.key()?;
        return header.published_snapshot(snapshot, execution_key);
    }
    if let Some(scope) = value.engine_scope() {
        return scope.project_observation(value);
    }
    serialize(value.published_context()?)
}

pub(crate) fn serialize(projected: impl Serialize) -> Result<Value> {
    serde_json::to_value(projected)
        .map_err(|_| locate_error!(DeliveryProblem::Integrity.error(), "evidence.publication_context.serialize"))
}
