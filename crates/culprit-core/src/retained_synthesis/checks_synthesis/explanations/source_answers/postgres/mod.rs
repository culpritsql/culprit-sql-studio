use super::{CollectionDescription, DiagnosticEpisode, Explanation, OriginalProjection, PostgresAnswer, Result};
use crate::evidence::NativeProjection;
use culprit_protocol::NativeReadContext;
mod transaction_metadata;

impl PostgresAnswer {
    pub(super) fn append_retained(
        &self,
        originals: &[&dyn OriginalProjection<NativeProjection>],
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
