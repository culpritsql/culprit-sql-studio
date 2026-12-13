//! Bind completed-spill runtime and definition receipts to the owner's pure interpreter.
use crate::telemetry::{CollectionDescription, TelemetryRecord};
use culprit_model::{Result, locate_error};
use culprit_mssql::plan_cache::runtime::spills_report::{
    self as owner, CompletedSpillDefinitionRow, CompletedSpillReference, CompletedSpillReport,
    CompletedSpillRuntimeRow,
    binding::{self, SpillEvidence},
    explain_read, invalid,
};

mod records;
pub use records::CompletedSpillRecord;
#[cfg(test)]
pub(crate) mod tests;

pub type CompletedSpillEvidence<'a> = SpillEvidence<'a, CollectionDescription, CompletedSpillRecord<'a>>;

pub fn explain(
    runtime: CompletedSpillEvidence<'_>,
    definitions: Option<CompletedSpillEvidence<'_>>,
) -> Result<CompletedSpillReport> {
    let runtime = runtime.runtime(CompletedSpillRecord::runtime)?;
    let definitions = definitions.map(|input| input.definitions(CompletedSpillRecord::definition)).transpose()?;
    binding::explain(runtime, definitions)
}

/// An independent captured entry may be displayed under unknown scan identity, with an explicit limit.
/// A known database/engine/endpoint/incarnation conflict cannot borrow the scan's namespace.
pub fn explain_snapshot(snapshot: &crate::SnapshotDraft) -> Result<Option<CompletedSpillReport>> {
    let Some(read) = crate::facts::mssql::cached_runtime(snapshot) else { return Ok(None) };
    if read.is_captured() {
        return if snapshot.matches_captured_database(&read.description.target) {
            explain_read(read).map(Some)
        } else {
            Err(locate_error!(invalid()))
        };
    }
    match snapshot.compare_target_namespace(&read.description.target) {
        culprit_model::time::Comparison::Compatible => explain_read(read).map(Some),
        culprit_model::time::Comparison::Incompatible(culprit_model::time::ComparisonReason::UnknownIdentity) => {
            explain_read(read).map(|mut report| {
                owner::append_namespace_limitation(&mut report.limitations);
                Some(report)
            })
        }
        _ => Err(locate_error!(invalid())),
    }
}
