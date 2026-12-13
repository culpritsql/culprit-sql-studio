//! A native question declares a finite read, separately from any host receipt authorizing it.
use culprit_model::{i18n::Message, message};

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

pub const fn prompt(question: PostgresQuestion) -> fn() -> Message {
    match question {
        PostgresQuestion::TransactionMetadata => || message!("view.transaction_metadata.title"),
    }
}

pub const fn dataset(question: PostgresQuestion) -> PostgresDataset {
    match question {
        PostgresQuestion::TransactionMetadata => PostgresDataset::TransactionMetadata,
    }
}
