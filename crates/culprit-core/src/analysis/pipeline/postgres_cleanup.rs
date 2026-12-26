//! Bind PostgreSQL retention populations and source outcomes to the cleanup report.
use crate::SnapshotDraft as Snapshot;
use crate::analysis::cleanup;
use culprit_checks::views::cleanup as portable;
use culprit_model::{SourceOutcome, cleanup_report::CleanupReport};
use culprit_postgres_knowledge::{cleanup_view, retention::RetentionSnapshot};
use std::collections::BTreeSet;

pub(crate) fn explain(snapshot: &mut Snapshot) -> Option<CleanupReport> {
    let original = crate::facts::postgres::scan::retention(snapshot)?;
    let mut sources = selected_sources(snapshot, original);
    let mut invalid = BTreeSet::new();
    let retention =
        Some(original).filter(|population| population.usable_for_cleanup(&snapshot.server.database, &sources));
    let recovered = if retention.is_none() {
        original
            .recover_holders(&snapshot.server.database, &mut invalid)
            .into_iter()
            .map(|(key, holder)| {
                let fact = crate::facts::PostgresFact::Retention(Box::new(holder.clone()));
                crate::Observation::engine_sample(holder.source.clone(), key, fact.into())
            })
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let mut native = recovered.iter().collect::<Vec<_>>();
    let coverage = portable::assess_reads(&sources, [], native.iter().copied().map(cleanup::native_row));
    let rejected = coverage.rejected;
    native.retain(|row| !rejected.contains(row.source.as_str()));
    invalid.extend(rejected);
    for source in &invalid {
        let positive = native.iter().any(|row| row.source == *source);
        portable::withhold_invalid_source(&mut sources, source, positive);
    }
    let explained = match retention {
        Some(population) => cleanup_view::explain_population(population, &sources)
            .and_then(|parts| cleanup::explain_parts(parts, &sources)),
        None => cleanup::explain(&native, &sources),
    };
    portable::finish_scan(explained, &mut snapshot.notes, invalid)
}

fn selected_sources(snapshot: &Snapshot, population: &RetentionSnapshot) -> Vec<SourceOutcome> {
    let names = population.cleanup_sources().collect::<BTreeSet<_>>();
    let selected = snapshot
        .sources
        .iter()
        .filter(|source| names.contains(source.source.as_str()) || cleanup_view::is_cleanup_source(&source.source))
        .cloned()
        .collect::<Vec<_>>();
    portable::merge_source_outcomes(
        &selected,
        population.sources.iter().map(|source| (source.source.as_str(), source.state)),
    )
}
