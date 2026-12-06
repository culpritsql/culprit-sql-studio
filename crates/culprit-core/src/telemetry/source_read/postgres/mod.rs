use super::{
    CollectionDescription, DiagnosticEvidenceRef, ExportedRecord, Result, SourceReadFocus, SourceReadOriginals,
    SourceReadPrerequisite, SourceReadQuestion,
};
use crate::telemetry::{DiagnosticEpisode, DiagnosticSignal};
pub use culprit_postgres_knowledge::source_question::PostgresQuestion;

mod transaction_metadata;
mod transaction_metadata_continuation;

pub use transaction_metadata::TransactionMetadataAnswer;
pub use transaction_metadata_continuation::TransactionMetadataContinuation;

mod answers;
pub use answers::PostgresAnswer;

mod prerequisite;
pub use prerequisite::PostgresPrerequisite;

/// Connects the native question to the checked diagnostic originals and stage transitions.
pub(super) trait PostgresQuestionReceipts {
    fn complete(self, episode: &DiagnosticEpisode, originals: &SourceReadOriginals<'_>) -> Result<DiagnosticEpisode>;
    fn nominate(self, episode: &DiagnosticEpisode) -> Option<SourceReadFocus>;
    fn nominate_followup(
        self,
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        reference: &DiagnosticEvidenceRef,
        row: &ExportedRecord,
    ) -> Result<Option<SourceReadFocus>>;
}
impl PostgresQuestionReceipts for PostgresQuestion {
    fn complete(self, episode: &DiagnosticEpisode, originals: &SourceReadOriginals<'_>) -> Result<DiagnosticEpisode> {
        match self {
            Self::TransactionMetadata => episode.complete_transaction_metadata_read(
                originals.intent,
                originals.original_source,
                originals.original,
                originals.source,
                originals.capture,
                originals.rows,
            ),
        }
    }

    fn nominate(self, episode: &DiagnosticEpisode) -> Option<SourceReadFocus> {
        match self {
            Self::TransactionMetadata => {
                let (
                    DiagnosticSignal::TransactionMetadataWait { key, statement_identity: Some(statement), mechanism },
                    None,
                ) = (&episode.signal, &episode.report)
                else {
                    return None;
                };
                Some(SourceReadFocus {
                    question: SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata),
                    prerequisite: SourceReadPrerequisite::Postgres(
                        PostgresPrerequisite::ObservedTransactionMetadataWait {
                            key: key.clone(),
                            statement_identity: statement.clone(),
                            mechanism: *mechanism,
                        },
                    ),
                    target: episode.scope.target.clone(),
                    basis: Box::new(episode.first.clone()),
                })
            }
        }
    }

    fn nominate_followup(
        self,
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        reference: &DiagnosticEvidenceRef,
        row: &ExportedRecord,
    ) -> Result<Option<SourceReadFocus>> {
        match self {
            Self::TransactionMetadata => {
                SourceReadFocus::from_transaction_metadata_continuation(episode, source, reference, row)
            }
        }
    }
}
