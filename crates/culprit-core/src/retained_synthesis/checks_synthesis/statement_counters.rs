//! Counter-only originals retain an explicit application-analysis limitation instead of a healthy empty result.
//! When qualified same-owner SQL definitions accompany a guarded PostgreSQL counter roster, the shared pipeline
//! evaluates ordinary performance checks without inventing intervals, origins or executable schema SQL.
use super::{
    DerivedFinding, Finding, FindingContext, OriginalProjection, Result, SnapshotDataset, capacity, finding_rows,
};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::collected_evidence::{
    catalogs::CatalogContext,
    statement_counters::{StatementCounterOutcome, StatementFindingEvidence, analyze_statement_counters_in},
};
use culprit_protocol::{
    DiagnosticEvidenceRef, IncidentDatabaseSelector,
    derived_diagnosis::{DerivedFindingScope, DerivedQuery, MAX_DERIVED_REFERENCES},
};
use std::collections::{BTreeMap, BTreeSet};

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
                let (query, inputs) = finding_evidence(finding, &evaluated.query_evidence)?;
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

fn finding_evidence(
    finding: &Finding,
    evidence: &BTreeMap<String, StatementFindingEvidence>,
) -> Result<(Option<DerivedQuery>, Vec<DiagnosticEvidenceRef>)> {
    let matched: Vec<&StatementFindingEvidence> =
        finding.queries.iter().filter_map(|query| evidence.get(&query.id)).collect();
    let query = match matched.as_slice() {
        [single] if finding.queries.len() == 1 => Some(DerivedQuery {
            identity: single.identity.clone(),
            reference: single.definition_ref.clone(),
            sql: single.sql.clone(),
        }),
        _ => None,
    };
    let mut inputs = Vec::new();
    let mut seen = BTreeSet::new();
    for reference in matched.iter().flat_map(|item| &item.inputs) {
        if seen.insert(reference.key()?) {
            inputs.push(reference.clone());
        }
        if inputs.len() > MAX_DERIVED_REFERENCES {
            return Err(capacity());
        }
    }
    Ok((query, inputs))
}
