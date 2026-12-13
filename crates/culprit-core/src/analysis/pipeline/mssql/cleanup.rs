//! Bind independent cleanup acquisitions. Owners retain the original readings and qualify each source separately.
use crate::SnapshotDraft as Snapshot;
use crate::analysis::cleanup::{self, CleanupEvidence};
use culprit_checks::views::cleanup as portable;
use culprit_model::{SourceOutcome, cleanup_report::CleanupReport};
use culprit_mssql::operations::reads::cleanup::CleanupFamily;
use culprit_postgres_knowledge::{cleanup_view, retention::RetentionSnapshot};
use std::collections::BTreeSet;

pub(crate) fn explain(snapshot: &mut Snapshot) -> Option<CleanupReport> {
    let original = snapshot.pressure.as_ref().and_then(|pressure| pressure.native.retention.as_ref());
    if original.is_none() && crate::facts::mssql::cleanups(snapshot).next().is_none() {
        return None;
    }
    let mut sources = selected_sources(snapshot, original);
    let mut invalid = BTreeSet::new();
    let retention = original.filter(|population| population.usable_for_cleanup(&snapshot.server.database, &sources));
    let recovered = original
        .filter(|_| retention.is_none())
        .into_iter()
        .flat_map(|population| population.recover_holders(&snapshot.server.database, &mut invalid))
        .map(|(key, holder)| crate::Observation::engine_sample(holder.source.clone(), key, holder.clone().into()))
        .collect::<Vec<_>>();
    let mut native = Vec::new();
    let mut rejected = BTreeSet::new();
    for read in crate::facts::mssql::cleanups(snapshot) {
        if read.is_valid() {
            native.extend(&read.observations);
        } else {
            rejected.insert(read.source.clone());
        }
    }
    native.extend(&recovered);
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
    let explained = cleanup::explain(CleanupEvidence { retention, native: &native }, &sources);
    portable::finish_scan(explained, &mut snapshot.notes, invalid)
}

fn selected_sources(snapshot: &Snapshot, population: Option<&RetentionSnapshot>) -> Vec<SourceOutcome> {
    let names = crate::facts::mssql::cleanups(snapshot)
        .map(|read| read.source.as_str())
        .chain(population.into_iter().flat_map(RetentionSnapshot::cleanup_sources))
        .collect::<BTreeSet<_>>();
    let selected = snapshot
        .sources
        .iter()
        .filter(|source| {
            names.contains(source.source.as_str())
                || cleanup_view::is_cleanup_source(&source.source)
                || CleanupFamily::declared(&source.source).is_some_and(CleanupFamily::explains_cleanup)
        })
        .cloned()
        .collect::<Vec<_>>();
    cleanup::merge_sources(&selected, population)
}

#[cfg(test)]
mod tests;
