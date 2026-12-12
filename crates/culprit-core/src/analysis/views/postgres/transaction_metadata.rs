//! Bind the closed original answer to the owner's pure transaction-metadata interpretation.
use crate::telemetry::*;
use culprit_model::{Error, Result, locate_error};
use culprit_postgres_knowledge::transaction_metadata::report::{TransactionMetadataInput, explain_with_slrus};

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
    if !answer.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let input = TransactionMetadataInput {
        mechanism: answer.mechanism,
        source_state: answer.source_state,
        observation_key: answer.observation.as_ref().map(|reference| &reference.native_key),
        basis_key: &answer.basis.native_key,
        result_context: &answer.result_context,
        request_end: answer.request_end,
        overflowed_backends: &answer.overflowed_backends,
    };
    let presentation = explain_with_slrus(&input, point, |has_point| {
        comparison::compare(answer, if has_point { originals } else { &[] })
    })?;
    Ok(TransactionMetadataReport {
        mechanism: presentation.mechanism,
        source_state: presentation.source_state,
        summary: presentation.summary,
        investigation: presentation.investigation,
        verify: presentation.verify,
        observed_overflows: presentation.observed_overflows,
        slru_changes: presentation.slru_changes,
        observed_xmin_sources: presentation.observed_xmin_sources,
        limitations: presentation.limitations,
        limitation_messages: presentation.limitation_messages,
    })
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
