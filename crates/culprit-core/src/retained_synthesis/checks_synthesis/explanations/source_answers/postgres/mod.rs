use super::{DiagnosticEpisode, Explanation, PostgresAnswer, Result};
use crate::retained_synthesis::checks_synthesis::IncidentReferences;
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
}
