//! Bind completed-spill runtime and definition receipts to the owner's pure interpreter.
use crate::telemetry::NativeDataset;
use crate::telemetry::*;
use culprit_model::Result;
use culprit_model::coverage::SourceOutcome;
use culprit_mssql::plan_cache::runtime::spills_report::{
    self as owner, CompletedSpillDefinitionRow, CompletedSpillRenderInput, CompletedSpillRuntimeRow, invalid,
};
use culprit_mssql::plan_cache::runtime::spills_report::{CompletedSpillReference, CompletedSpillReport};
use culprit_mssql_portable::capture::MssqlDataset;

mod records;
use culprit_model::locate_error;
use culprit_mssql::plan_cache::runtime::spills_report::explain_read;
pub use records::CompletedSpillRecord;
#[cfg(test)]
pub(crate) mod tests;
mod validation;

pub struct CompletedSpillEvidence<'a> {
    /// The actual original read owner's opaque identity, independent of native member/counter continuity.
    pub read_id: &'a str,
    pub source: &'a CollectionDescription,
    pub rows: &'a [CompletedSpillRecord<'a>],
    pub sources: &'a [SourceOutcome],
    pub read_complete: bool,
}

pub fn explain(
    runtime: CompletedSpillEvidence<'_>,
    definitions: Option<CompletedSpillEvidence<'_>>,
) -> Result<CompletedSpillReport> {
    let read = validation::capture(
        &runtime,
        &[SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime))],
        CompletedSpillRecord::runtime,
    )?;
    let definitions_read = definitions
        .as_ref()
        .map(|input| {
            validation::capture(
                input,
                &[
                    SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)),
                    SnapshotDataset::RetainedPlans,
                ],
                |row| row.definition(input.source),
            )
        })
        .transpose()?;
    let (definition_context, def_rows) =
        definitions_read.map(|bound| (Some(bound.context), bound.rows)).unwrap_or_default();
    owner::render(CompletedSpillRenderInput {
        context: read.context,
        rows: &read.rows,
        sources: runtime.sources,
        read_complete: runtime.read_complete,
        native_rows: read.native_rows,
        definition_context,
        definitions: &def_rows,
        definition_sources: definitions.as_ref().map_or(&[], |input| input.sources),
        definition_read_complete: definitions.as_ref().map(|input| input.read_complete),
    })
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
