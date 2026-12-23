//! A native question declares a finite read, separately from any host receipt authorizing it.
use culprit_model::message;
use culprit_protocol::source_read::{ReadAuthority, ReadPolicy, ReadSource, SnapshotQuestion, SnapshotRows};

pub use culprit_postgres_portable::capture::PostgresQuestion;

pub use culprit_postgres_portable::capture::PostgresDataset;

pub trait DatasetRules: Sized {
    fn retained_point_family(self) -> culprit_protocol::RetainedPointFamily;
    fn streams(self) -> &'static [culprit_protocol::TelemetryStream];
}

impl DatasetRules for PostgresDataset {
    fn retained_point_family(self) -> culprit_protocol::RetainedPointFamily {
        match self {
            Self::TransactionMetadata => culprit_protocol::RetainedPointFamily::TransactionMetadata,
        }
    }

    fn streams(self) -> &'static [culprit_protocol::TelemetryStream] {
        match self {
            Self::TransactionMetadata => &[culprit_protocol::TelemetryStream::OperationalSamples],
        }
    }
}

pub const fn definition(question: PostgresQuestion) -> SnapshotQuestion<PostgresDataset> {
    match question {
        PostgresQuestion::TransactionMetadata => SnapshotQuestion {
            dataset: PostgresDataset::TransactionMetadata,
            rows: SnapshotRows::Restricted,
            policy: ReadPolicy {
                order: 3,
                authority: ReadAuthority::Local,
                source: ReadSource::Fixed(crate::transaction_metadata::POSTGRES_TRANSACTION_METADATA_SOURCE),
                needs_live_episode: true,
                prompt: Some(|| message!("view.transaction_metadata.title")),
                missing_right: None,
            },
        },
    }
}
