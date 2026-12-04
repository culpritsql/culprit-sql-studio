use super::*;
use culprit_core::evidence::NativeProjection;
mod transaction_metadata;

pub(super) fn matches_result(
    value: &PostgresAnswer,
    source: &CollectionDescription,
    context: &NativeReadContext,
) -> bool {
    match value {
        PostgresAnswer::TransactionMetadata(answer) => {
            context == &answer.result_context
                && source.observation.snapshot().and_then(|snapshot| snapshot.coverage_state().ok())
                    == Some(answer.source_state)
        }
    }
}

pub(super) fn append(
    originals: &[&dyn OriginalProjection<NativeProjection>],
    episode: &DiagnosticEpisode,
    value: &PostgresAnswer,
    followup: &mut Explanation,
) -> Result<()> {
    match value {
        PostgresAnswer::TransactionMetadata(answer) => {
            transaction_metadata::append(originals, episode, answer, followup)
        }
    }
}
