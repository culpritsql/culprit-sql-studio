//! Warehouse synthesis for database-scoped Operational, PlanCacheSummary, and Cleanup captures.
use crate::evidence::NativeProjection;
use culprit_model::resources::OpenTransaction;
mod mssql;
use super::{DerivedFinding, Finding, FindingContext, Result, finding_rows};
use crate::retained_synthesis::collected_evidence::catalogs::CatalogContext;
use culprit_evidence::original_projection::{OriginalProjection, finding::OperationalEvidence};
use culprit_protocol::{DiagnosticEvidenceRef, IncidentDatabaseSelector, derived_diagnosis::DerivedFindingScope};

pub(super) fn supports(original: &dyn OriginalProjection<NativeProjection>) -> bool {
    crate::retained_synthesis::collected_evidence::supports_operational(original)
}

pub(super) fn findings(
    selection: &super::SelectedOriginals<'_, NativeProjection>,
    catalogs: &CatalogContext,
    meaning: Option<&dyn crate::retained_synthesis::collected_evidence::native_operations::OperationalProjection>,
    context: &mut FindingContext<'_>,
) -> Result<Vec<DerivedFinding>> {
    let primary = selection.primary();
    let analysis = crate::retained_synthesis::collected_evidence::analyze_operational_original_registered(
        primary,
        catalogs,
        context.pipeline,
        context.engine.roster(),
        context.engine.owner(),
        meaning,
    )?;
    context.assess_report(
        DerivedFindingScope::Operational,
        &analysis.report,
        &analysis.limitations,
        catalogs.inputs(),
    )?;
    let database = primary.source().target.database().map(IncidentDatabaseSelector::from_route).transpose()?;
    let cleanup = analysis.report.snapshot.pressure.as_ref().and_then(|pressure| pressure.oldest_transaction.as_ref());
    let mut findings = finding_rows::FindingRows::new();
    for finding in &analysis.report.findings {
        let holder = cleanup.filter(|owner| finding.facts.cleanup_holder.as_ref() == Some(&owner.session));
        let inputs = references(primary, finding, meaning, holder, &analysis.measured)?;
        let query = meaning.map(|projection| projection.representative(primary, finding)).transpose()?.flatten();
        let inputs = catalogs.provenance.complete_inputs(selection.all(), &finding.facts.catalog_refs, inputs)?;
        let derived = context.finding(database.clone(), finding.clone(), inputs, query);
        findings.admit_from_snapshot(finding, derived, &analysis.report.snapshot, context.engine, context.budget)?;
    }
    Ok(findings.finish())
}

fn references(
    original: &dyn OriginalProjection<NativeProjection>,
    finding: &Finding,
    native: Option<&dyn crate::retained_synthesis::collected_evidence::native_operations::OperationalProjection>,
    holder: Option<&OpenTransaction>,
    measured: &OperationalEvidence,
) -> Result<Vec<DiagnosticEvidenceRef>> {
    let positions = original.records().iter().enumerate().filter_map(|(position, row)| {
        let record = &row.row().record;
        let matches = record.operational().is_some_and(|point| {
            holder.is_some_and(|owner| point.supports_retained_cleanup(owner))
                || (matches!(point.body, crate::ObservationBody::OperationalSpace(_))
                    && finding
                        .facts
                        .storage_point
                        .as_ref()
                        .is_some_and(|origin| origin.identifies(&point.source, &point.key)))
        }) || native.is_some_and(|projection| projection.includes(record, finding));
        matches.then_some(position)
    });
    measured.references(original, &finding.facts.base, positions)
}
