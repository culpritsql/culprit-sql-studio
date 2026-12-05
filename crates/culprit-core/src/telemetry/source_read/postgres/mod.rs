use super::*;
pub use culprit_postgres_knowledge::source_question::PostgresQuestion;

pub(super) const fn declaration(question: PostgresQuestion) -> super::question::QuestionDefinition {
    use super::question::{QuestionDefinition, ReadAuthority};
    match question {
        PostgresQuestion::TransactionMetadata => QuestionDefinition {
            order: 3,
            authority: ReadAuthority::Local,
            dataset: Some(SnapshotDataset::Postgres(PostgresDataset::TransactionMetadata)),
            source: None,
            needs_live_episode: true,
            prompt: Some(|| PostgresQuestion::TransactionMetadata.prompt()),
        },
    }
}

mod transaction_metadata;
mod transaction_metadata_continuation;

pub use transaction_metadata::*;
pub use transaction_metadata_continuation::TransactionMetadataContinuation;

mod answers;
pub use answers::PostgresAnswer;

mod prerequisite;
pub(super) use answers::complete_question;
pub use prerequisite::PostgresPrerequisite;
pub(super) use prerequisite::{nominate, nominate_followup};
