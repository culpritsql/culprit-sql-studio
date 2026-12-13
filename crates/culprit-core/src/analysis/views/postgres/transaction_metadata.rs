//! Bind the closed original answer to the owner's pure transaction-metadata interpretation.

use culprit_postgres_knowledge::transaction_metadata::{TransactionMetadataAnswer, report::TransactionMetadataReport};

use crate::telemetry::*;
use culprit_model::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_postgres_knowledge::transaction_metadata::report;

pub(crate) mod comparison;
pub use comparison::SlruOriginal;

pub fn explain(
    answer: &TransactionMetadataAnswer,
    point: Option<&PostgresTransactionMetadata>,
    originals: &[SlruOriginal<'_>],
) -> Result<TransactionMetadataReport> {
    let endpoints = comparison::endpoints(if point.is_some() { originals } else { &[] })?;
    report::explain(answer, point, &endpoints)
}

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}
