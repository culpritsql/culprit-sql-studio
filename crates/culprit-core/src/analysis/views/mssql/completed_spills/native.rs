use super::{
    CachedRuntimeRead, CompletedSpillRecord, CompletedSpillReference, CompletedSpillRenderInput, CompletedSpillReport,
    CompletedSpillRuntimeRow, Result, invalid, owner,
};
use culprit_model::locate_error;
use culprit_mssql::plan_cache::runtime::read::RuntimeSample;
use std::collections::BTreeMap;

/// The original read validates the whole population and reconstructs captured receipts. Native rows
/// get positions scoped to their read key. Neither path invents archived definitions or receipts.
pub fn explain_read(read: &CachedRuntimeRead) -> Result<CompletedSpillReport> {
    let captured = read.captured_references().map_err(|_| locate_error!(invalid()))?;
    let snapshot = read.description.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    let context = read.description.snapshot_read_context().map_err(|_| locate_error!(invalid()))?;
    let references = match captured {
        Some(references) if references.len() == read.observations.len() => references
            .into_iter()
            .map(|reference| CompletedSpillReference::Captured { reference: Box::new(reference) })
            .collect::<Vec<_>>(),
        Some(_) => return Err(locate_error!(invalid())),
        None => {
            let read_key = read.read_key()?;
            read.observations
                .iter()
                .map(|row| Ok(CompletedSpillRecord::native_runtime(read_key.clone(), row)?.reference))
                .collect::<Result<Vec<_>>>()?
        }
    };
    let mut counts = BTreeMap::<&str, usize>::new();
    let mut rows = Vec::with_capacity(read.observations.len());
    for (row, reference) in read.observations.iter().zip(&references) {
        *counts.entry(&row.source).or_default() += 1;
        rows.push(CompletedSpillRuntimeRow {
            reference,
            sample: row.cached_runtime().ok_or_else(|| locate_error!(invalid()))?,
        });
    }
    let sources = owner::native_source_outcomes(&snapshot.sources, &counts, read.read_complete)?;
    owner::render(CompletedSpillRenderInput {
        context,
        rows: &rows,
        sources: &sources,
        read_complete: read.read_complete,
        native_rows: snapshot.records,
        definitions: &[],
        definition_sources: &[],
        definition_context: None,
        definition_read_complete: None,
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
