use super::{
    BTreeMap, CachedRuntimeRead, CachedRuntimeReadOrigin, CompletedSpillEvidence, CompletedSpillRecord,
    CompletedSpillReport, Result, explain, invalid, owner,
};
use culprit_model::locate_error;

/// Native and captured reads use the same classification. The native owner supplies its read identity;
/// captured adapters authenticate each immutable receipt before entering `explain`.
pub fn explain_read(read: &CachedRuntimeRead) -> Result<CompletedSpillReport> {
    if !read.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let read_complete = read.read_complete;
    let read_id = read.read_id()?;
    let read_key = read.read_key()?;
    let references = read.captured_references()?;
    let rows = read
        .observations
        .iter()
        .enumerate()
        .map(|(index, row)| match references.as_ref() {
            Some(references) => references
                .get(index)
                .cloned()
                .map(|reference| CompletedSpillRecord::captured_runtime(reference, row))
                .ok_or_else(|| locate_error!(invalid())),
            None => CompletedSpillRecord::native_runtime(read_key.clone(), row),
        })
        .collect::<Result<Vec<_>>>()?;
    let snapshot = read.description.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    let mut counts = BTreeMap::<&str, usize>::new();
    for row in &read.observations {
        *counts.entry(&row.source).or_default() += 1;
    }
    let sources = owner::native_source_outcomes(&snapshot.sources, &counts, read_complete)?;
    explain(
        CompletedSpillEvidence {
            read_id: &read_id,
            source: &read.description,
            rows: &rows,
            sources: &sources,
            read_complete,
        },
        None,
    )
}

/// An independent captured entry may be displayed under unknown scan identity, with an explicit limit.
/// A known database/engine/endpoint/incarnation conflict cannot borrow the scan's namespace.
pub fn explain_snapshot(snapshot: &crate::SnapshotDraft) -> Result<Option<CompletedSpillReport>> {
    let Some(read) = crate::facts::mssql::cached_runtime(snapshot) else { return Ok(None) };
    if matches!(read.origin, CachedRuntimeReadOrigin::Captured { .. }) {
        return if read.matches_native_database(snapshot) {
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
