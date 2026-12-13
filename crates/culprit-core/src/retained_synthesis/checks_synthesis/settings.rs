//! Ordinary configuration findings use native settings, the installed Pipeline and the common Gold rows.
use super::{DerivedFinding, Finding, FindingContext, Result, SubjectKind, TelemetryRecord, finding_rows};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::collected_evidence::settings::SettingsProjection;
use culprit_evidence::original_projection::OriginalProjection;
use culprit_protocol::{DiagnosticEvidenceRef, IncidentDatabaseSelector, derived_diagnosis::DerivedFindingScope};

pub(super) fn findings(
    projection: SettingsProjection<'_>,
    context: &mut FindingContext<'_>,
) -> Result<Vec<DerivedFinding>> {
    let original = projection.original();
    let analysis = projection.analyze(context.pipeline, context.engine)?;
    context.assess_report(DerivedFindingScope::Settings, &analysis.report, &analysis.limitations, &[])?;
    let database = original.source().target.database().map(IncidentDatabaseSelector::from_route).transpose()?;
    let native = crate::engines::native_spec(context.engine.owner());
    let mut findings = finding_rows::FindingRows::new();
    for finding in &analysis.report.findings {
        let inputs = references(original, finding, native)?;
        let derived = context.finding(database.clone(), finding.clone(), inputs, None);
        findings.admit_from_snapshot(finding, derived, &analysis.report.snapshot, context.engine, context.budget)?;
    }
    Ok(findings.finish())
}
fn references(
    original: &dyn OriginalProjection<NativeProjection>,
    finding: &Finding,
    native: &dyn crate::engines::NativeEngineSpec,
) -> Result<Vec<DiagnosticEvidenceRef>> {
    if finding.subject.kind != SubjectKind::Setting {
        return Ok(vec![]);
    }
    original
        .records()
        .iter()
        .enumerate()
        .filter(|(_, row)| {
            matches!(&row.row().record, TelemetryRecord::Setting(setting)
                if native.supplies_setting_evidence(setting, &finding.subject.name))
        })
        .map(|(position, _)| original.reference(position))
        .collect()
}
