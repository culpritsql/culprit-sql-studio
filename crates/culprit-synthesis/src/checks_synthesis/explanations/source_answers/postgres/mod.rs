use super::*;
mod transaction_metadata;
pub(super) fn append(
    originals: &[&dyn OriginalProjection],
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
