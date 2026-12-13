//! Only the local owner adds a stable authenticated entry reference to the same curated report projection.
use crate::{LocalSnapshotAnalysis, presentation::mask::IdentityMasker};
use culprit_core::reports::mssql::TableMemoryReport;
use culprit_model::disclosure::SqlDisclosure;
use culprit_model::error::Result;
use serde_json::{Value, json};
pub(super) fn value_with(
    analysis: &LocalSnapshotAnalysis,
    report: &TableMemoryReport,
    policy: Option<SqlDisclosure>,
    masker: &IdentityMasker<'_>,
) -> Result<Value> {
    let mut value = match policy {
        Some(policy) => crate::presentation::waits::wire::table_memory::value_with(report, policy, masker),
        None => crate::presentation::waits::wire::table_memory::local_operator_value(report),
    };
    if let Some(original) = &report.original
        && report.observed_rows == 1
    {
        value["entries"][0]["reference"] = json!(crate::presentation::local_capture::entry_reference_with(
            analysis,
            &original.target.key()?,
            policy,
            masker
        ));
    }
    Ok(value)
}
