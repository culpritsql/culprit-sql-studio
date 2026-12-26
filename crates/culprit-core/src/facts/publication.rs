use super::{EngineFact, ask};
use crate::redact::SourceLabels;
use crate::telemetry::{ActivityCaptureHeader, SourceObservation, SourceReadExecutionScope};
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::{Result, locate_error};
use culprit_protocol::{
    required_answers::{ReplacedPart, RequiredAnswers},
    source_observation::{PublishedScope, ScopedRead},
};
use serde_json::Value;

impl EngineFact {
    /// A capture whose scope nobody can publish is refused as a whole.
    pub(crate) fn project_observation(&self, source: &SourceObservation) -> Result<Value> {
        let invalid = || locate_error!(DeliveryProblem::Integrity.error(), "evidence.publication_context.native_fact");
        let read = match source {
            SourceObservation::Snapshot { snapshot, header: None, .. } => ScopedRead::Snapshot(snapshot),
            SourceObservation::SampleHistory { header, .. } => ScopedRead::History(header),
            SourceObservation::Activity {
                snapshot,
                header: Some(ActivityCaptureHeader::FocusedBlocking { result }),
                ..
            } => ScopedRead::Blocking { snapshot, result: &**result },
            SourceObservation::Activity {
                snapshot, header: Some(ActivityCaptureHeader::SourceRead(header)), ..
            } => {
                let question = source.source_read_question().ok_or_else(invalid)?;
                let execution = SourceReadExecutionScope::from_context(question, &header.execution)?;
                ScopedRead::Activity { snapshot, keys: header.published_keys(execution.key()?)? }
            }
            _ => return Err(invalid()),
        };
        ask!(scopes, self, |own| own.published_scope(read), Ok(None))?.ok_or_else(invalid)
    }

    pub(crate) fn replaced_parts(&self) -> Result<Vec<ReplacedPart>> {
        ask!(every, self, |fact| RequiredAnswers::<SourceLabels>::replaced_parts(fact))
    }
}
