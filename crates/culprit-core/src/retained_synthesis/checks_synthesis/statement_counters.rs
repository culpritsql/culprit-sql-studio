//! Counter-only originals retain an explicit application-analysis limitation instead of a healthy empty result.
//! When qualified same-owner SQL definitions accompany a guarded PostgreSQL counter roster, the shared pipeline
//! evaluates ordinary performance checks without inventing intervals, origins or executable schema SQL.
use super::{FindingContext, Result, SnapshotDataset};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::collected_evidence::{
    catalogs::CatalogContext,
    statement_counters::{StatementCounterOutcome, analyze_statement_counters_in},
};
use culprit_evidence::original_projection::finding::FindingEvidence;
use culprit_protocol::derived_diagnosis::DerivedFindingScope;

pub(super) fn supports(original: &NativeProjection<'_>) -> bool {
    original.source().observation.snapshot().is_some_and(|header| header.dataset == SnapshotDataset::StatementCounters)
}

pub(super) fn project(
    primary: &NativeProjection<'_>,
    originals: &[&NativeProjection<'_>],
    catalogs: &CatalogContext,
    context: &mut FindingContext<'_>,
) -> Result<()> {
    let roster = context.engine.roster();
    let outcome =
        analyze_statement_counters_in(primary, originals, context.pipeline, catalogs, context.earlier, roster)?;
    match outcome {
        StatementCounterOutcome::CounterOnly { limitations } => context.record_counter_gap(limitations),
        StatementCounterOutcome::Evaluated(evaluated) => {
            context.hours.extend(evaluated.hour);
            context.project(
                DerivedFindingScope::StatementCounters,
                &evaluated.report,
                &evaluated.limitations,
                catalogs.inputs(),
                |finding| {
                    let statement = finding.facts.recorded_statement.as_deref().map(|recorded| &recorded.statement);
                    let found = evaluated.query_evidence.finding(&finding.queries, statement)?;
                    let links =
                        catalogs.provenance.complete_links(originals, &finding.facts.catalog_refs, found.links)?;
                    Ok(FindingEvidence { links, ..found })
                },
            )
        }
    }
}
