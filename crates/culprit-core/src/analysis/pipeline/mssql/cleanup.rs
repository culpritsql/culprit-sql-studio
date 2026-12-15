//! Bind independent SQL Server cleanup acquisitions and qualify each source separately.
use crate::SnapshotDraft as Snapshot;
use crate::analysis::cleanup::{self, CleanupEvidence};
use culprit_checks::views::cleanup as portable;
use culprit_model::{SourceOutcome, cleanup_report::CleanupReport};
use culprit_mssql::operations::reads::cleanup::CleanupFamily;
use std::collections::BTreeSet;

pub(crate) fn explain(snapshot: &mut Snapshot) -> Option<CleanupReport> {
    if !super::owns_snapshot(snapshot) || crate::facts::mssql::cleanups(snapshot).next().is_none() {
        return None;
    }
    let mut sources = selected_sources(snapshot);
    let mut invalid = BTreeSet::new();
    let mut native = Vec::new();
    let mut rejected = BTreeSet::new();
    for read in crate::facts::mssql::cleanups(snapshot) {
        if read.is_valid() {
            native.extend(&read.observations);
        } else {
            rejected.insert(read.source.clone());
        }
    }
    let coverage = portable::assess_reads(
        &sources,
        crate::facts::mssql::cleanups(snapshot).map(|read| read.source.as_str()),
        native.iter().copied().map(cleanup::native_row),
    );
    rejected.extend(coverage.rejected);
    native.retain(|row| !rejected.contains(row.source.as_str()));
    invalid.extend(rejected);
    for source in &invalid {
        let positive = native.iter().any(|row| row.source == *source);
        portable::withhold_invalid_source(&mut sources, source, positive);
    }
    let explained = cleanup::explain(CleanupEvidence { retention: None, native: &native }, &sources);
    portable::finish_scan(explained, &mut snapshot.notes, invalid)
}

fn selected_sources(snapshot: &Snapshot) -> Vec<SourceOutcome> {
    let names = crate::facts::mssql::cleanups(snapshot).map(|read| read.source.as_str()).collect::<BTreeSet<_>>();
    snapshot
        .sources
        .iter()
        .filter(|source| {
            names.contains(source.source.as_str())
                || CleanupFamily::declared(&source.source).is_some_and(CleanupFamily::explains_cleanup)
        })
        .cloned()
        .collect()
}
