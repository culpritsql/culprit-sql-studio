use super::*;
source_questions!(PostgresQuestion,
    TransactionMetadata => (3, Local, Some(SnapshotDataset::Postgres(PostgresDataset::TransactionMetadata)), None, true, Some(|| crate::t!("view.transaction_metadata.title"))),
);

mod transaction_metadata;
mod transaction_metadata_continuation;

pub use transaction_metadata::*;
pub use transaction_metadata_continuation::TransactionMetadataContinuation;

mod answers;
pub use answers::PostgresAnswer;

mod prerequisite;
pub use prerequisite::PostgresPrerequisite;
