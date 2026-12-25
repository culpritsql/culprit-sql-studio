use super::{
    CollectionDescription, DiagnosticEvidenceRef, ExportedRecord, Result, SourceReadFocus, SourceReadPrerequisite,
    SourceReadQuestion,
};
use crate::telemetry::{
    ActivityObservation, DiagnosticEpisode, DiagnosticSignal, EngineSignal, PostgresDiagnosticSignal,
};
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
            (DiagnosticSignal::Engine(EngineSignal::Postgres(signal)), None) => Some(signal),
            _ => None,
        }
    }

    pub(super) fn nominate_postgres_question(&self, question: PostgresQuestion) -> Option<SourceReadFocus> {
        match question {
            PostgresQuestion::TransactionMetadata => Some(SourceReadFocus {
                question: SourceReadQuestion::Postgres(question),
                prerequisite: SourceReadPrerequisite::Postgres(PostgresPrerequisite::from_signal(
                    self.postgres_wait()?,
                )?),
                target: self.scope.target.clone(),
                basis: Box::new(self.first.clone()),
            }),
        }
    }
}
