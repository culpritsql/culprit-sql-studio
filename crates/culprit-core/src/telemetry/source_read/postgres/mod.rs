use super::{
    CollectionDescription, DiagnosticEvidenceRef, ExportedRecord, Result, SourceReadFocus, SourceReadPrerequisite,
    SourceReadQuestion,
};
use crate::telemetry::PostgresDiagnosticSignal;
use crate::telemetry::{DiagnosticEpisode, DiagnosticSignal};
use culprit_postgres_portable::capture::PostgresQuestion;

mod transaction_metadata;
mod transaction_metadata_continuation;

pub use transaction_metadata_continuation::TransactionMetadataContinuation;

mod answers;
pub use answers::PostgresAnswer;

mod prerequisite;
pub use prerequisite::PostgresPrerequisite;

/// Connects the native question to the checked diagnostic originals and stage transitions.
pub(super) trait PostgresQuestionReceipts {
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
    fn nominate(self, episode: &DiagnosticEpisode) -> Option<SourceReadFocus> {
        match self {
            Self::TransactionMetadata => {
                let (
                    DiagnosticSignal::Postgres(PostgresDiagnosticSignal::TransactionMetadataWait {
                        key,
                        statement_identity: Some(statement),
                        mechanism,
                    }),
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
