//! Bind the closed original answer to the owner's pure transaction-metadata interpretation.
use crate::telemetry::*;
use culprit_model::Result;
use culprit_postgres_knowledge::transaction_metadata::report::explain_with_slrus;

mod comparison;
pub use comparison::SlruOriginal;
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub use comparison::compare as compare_slru;

pub fn explain(
    answer: &TransactionMetadataAnswer,
    point: Option<&PostgresTransactionMetadata>,
    originals: &[SlruOriginal<'_>],
) -> Result<TransactionMetadataReport> {
    explain_with_slrus(answer, point, |has_point| comparison::compare(answer, if has_point { originals } else { &[] }))
}

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}
