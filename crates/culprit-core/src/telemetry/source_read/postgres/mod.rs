use super::{
    CollectionDescription, DiagnosticEvidenceRef, ExportedRecord, Result, SourceReadFocus, SourceReadPrerequisite,
    SourceReadQuestion,
};
use crate::telemetry::{ActivityObservation, DiagnosticEpisode, DiagnosticSignal, PostgresDiagnosticSignal};
use culprit_postgres_portable::capture::PostgresQuestion;

mod transaction_metadata;
mod transaction_metadata_continuation;

pub type TransactionMetadataContinuation =
    culprit_postgres_knowledge::transaction_metadata::continuation::TransactionMetadataContinuation<
        ActivityObservation,
    >;

mod answers;
pub use answers::PostgresAnswer;

pub type PostgresPrerequisite =
    culprit_postgres_knowledge::transaction_metadata::prerequisite::PostgresPrerequisite<ActivityObservation>;

impl DiagnosticEpisode {
    fn postgres_wait(&self) -> Option<&PostgresDiagnosticSignal> {
        match (&self.signal, &self.report) {
            (DiagnosticSignal::Postgres(signal), None) => Some(signal),
            _ => None,
        }
    }
}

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
            Self::TransactionMetadata => Some(SourceReadFocus {
                question: SourceReadQuestion::Postgres(self),
                prerequisite: SourceReadPrerequisite::Postgres(PostgresPrerequisite::from_signal(
                    episode.postgres_wait()?,
                )?),
                target: episode.scope.target.clone(),
                basis: Box::new(episode.first.clone()),
            }),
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
