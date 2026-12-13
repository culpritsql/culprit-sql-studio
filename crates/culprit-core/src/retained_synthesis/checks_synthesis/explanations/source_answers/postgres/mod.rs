use super::{CollectionDescription, DiagnosticEpisode, Explanation, PostgresAnswer, Result};
use crate::retained_synthesis::checks_synthesis::IncidentReferences;
use culprit_protocol::NativeReadContext;
mod transaction_metadata;

impl PostgresAnswer {
    pub(super) fn append_retained(
        &self,
        originals: &IncidentReferences<'_>,
        episode: &DiagnosticEpisode,
        followup: &mut Explanation,
    ) -> Result<()> {
        match self {
            PostgresAnswer::TransactionMetadata(answer) => {
                transaction_metadata::append(originals, episode, answer, followup)
            }
        }
    }

    pub(super) fn matches_retained_result(&self, source: &CollectionDescription, context: &NativeReadContext) -> bool {
        match self {
            PostgresAnswer::TransactionMetadata(answer) => {
                context == &answer.result_context
                    && source.observation.snapshot().and_then(|snapshot| snapshot.coverage_state().ok())
                        == Some(answer.source_state)
            }
        }
    }
}
