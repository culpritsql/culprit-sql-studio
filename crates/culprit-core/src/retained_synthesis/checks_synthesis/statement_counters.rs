//! Counter-only originals retain an explicit application-analysis limitation instead of a healthy empty result.
//! When qualified same-owner SQL definitions accompany a guarded PostgreSQL counter roster, the shared pipeline
//! evaluates ordinary performance checks without inventing intervals, origins or executable schema SQL.
use super::{DerivedFinding, FindingContext, OriginalProjection, Result, SnapshotDataset, finding_rows};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::collected_evidence::{
    catalogs::CatalogContext,
    statement_counters::{StatementCounterOutcome, analyze_statement_counters_in},
};
use culprit_evidence::original_projection::finding::FindingEvidence;
use culprit_protocol::{IncidentDatabaseSelector, derived_diagnosis::DerivedFindingScope};

pub(super) fn supports(original: &dyn OriginalProjection<NativeProjection>) -> bool {
    original.source().observation.snapshot().is_some_and(|header| header.dataset == SnapshotDataset::StatementCounters)
}

pub(super) fn project(
    primary: &dyn OriginalProjection<NativeProjection>,
    originals: &[&dyn OriginalProjection<NativeProjection>],
    catalogs: &CatalogContext,
    context: &mut FindingContext<'_>,
) -> Result<Option<Vec<DerivedFinding>>> {
    let outcome =
        analyze_statement_counters_in(primary, originals, context.pipeline, catalogs, context.engine.roster())?;
    match outcome {
        StatementCounterOutcome::CounterOnly { limitations } => {
            context.record_counter_gap(limitations)?;
            Ok(None)
        }
        StatementCounterOutcome::Evaluated(evaluated) => {
            context.assess_report(
                DerivedFindingScope::StatementCounters,
                &evaluated.report,
                &evaluated.limitations,
                catalogs.inputs(),
            )?;
            let database = primary.source().target.database().map(IncidentDatabaseSelector::from_route).transpose()?;
            let mut findings = finding_rows::FindingRows::new();
            for finding in &evaluated.report.findings {
                let FindingEvidence { query, inputs } = evaluated.query_evidence.finding(&finding.queries)?;
                let inputs = catalogs.provenance.complete_inputs(originals, &finding.facts.catalog_refs, inputs)?;
                let derived = context.finding(database.clone(), finding.clone(), inputs, query);
                findings.admit_from_snapshot(
                    finding,
                    derived,
                    &evaluated.report.snapshot,
                    context.engine,
                    context.budget,
                )?;
            }
            Ok(Some(findings.finish()))
        }
    }
}
