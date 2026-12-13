//! Warehouse synthesis for standalone database catalog, index, constraint, sequence, and statistics captures.
use super::{DerivedFinding, FindingContext, Result, RetainedAccess, finding_rows};
use crate::evidence::NativeProjection;
use culprit_evidence::original_projection::OriginalProjection;
use culprit_protocol::{IncidentDatabaseSelector, derived_diagnosis::DerivedFindingScope};

pub(super) fn supports(original: &dyn OriginalProjection<NativeProjection>) -> bool {
    crate::retained_synthesis::collected_evidence::supports_catalog_findings(original)
}

pub(super) fn analyze(
    primary: &dyn OriginalProjection<NativeProjection>,
    originals: &[&dyn OriginalProjection<NativeProjection>],
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    engine: RetainedAccess<'_>,
) -> Result<crate::retained_synthesis::collected_evidence::RetainedCatalogAnalysis> {
    crate::retained_synthesis::collected_evidence::analyze_catalog_originals_in(
        primary,
        originals,
        pipeline,
        engine.roster(),
        engine.owner(),
    )
}

pub(super) fn project(
    primary: &dyn OriginalProjection<NativeProjection>,
    originals: &[&dyn OriginalProjection<NativeProjection>],
    analysis: crate::retained_synthesis::collected_evidence::RetainedCatalogAnalysis,
    context: &mut FindingContext<'_>,
) -> Result<Vec<DerivedFinding>> {
    let database = primary.source().target.database().map(IncidentDatabaseSelector::from_route).transpose()?;
    context.assess_report(
        DerivedFindingScope::Catalog,
        &analysis.report,
        &analysis.limitations,
        &analysis.companion_inputs,
    )?;

    let mut findings = finding_rows::FindingRows::new();
    for finding in &analysis.report.findings {
        let inputs = analysis.provenance.references(originals, &finding.facts.catalog_refs)?;
        let derived = context.finding(database.clone(), finding.clone(), inputs, None);
        findings.admit_from_snapshot(finding, derived, &analysis.report.snapshot, context.engine, context.budget)?;
    }
    Ok(findings.finish())
}
