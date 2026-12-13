//! Ordinary configuration findings use native settings, the installed Pipeline and the common Gold rows.
use super::{
    DerivedFinding, Finding, FindingContext, NativeSettingsFormat, Result, SnapshotDataset, SubjectKind,
    TelemetryRecord, finding_rows,
};
use crate::evidence::NativeProjection;
use culprit_evidence::original_projection::OriginalProjection;
use culprit_model::derived_diagnosis::DerivedContextIssue;
use culprit_postgres_knowledge::settings::cohort::PostgresSettingsAdviceLimit;
use culprit_protocol::{DiagnosticEvidenceRef, IncidentDatabaseSelector, derived_diagnosis::DerivedFindingScope};

pub(super) fn supports(original: &dyn OriginalProjection<NativeProjection>) -> bool {
    original.source().observation.snapshot_acquisition_context().is_some()
        && original
            .source()
            .observation
            .snapshot()
            .is_some_and(|snapshot| snapshot.dataset == SnapshotDataset::Settings)
        && original
            .source()
            .observation
            .snapshot_settings_context()
            .is_some_and(|context| context.is_valid_for(original.source().target.engine()))
}

pub(super) fn role_limitation(original: &dyn OriginalProjection<NativeProjection>) -> Option<DerivedContextIssue> {
    if !supports(original)
        || original.source().observation.snapshot_settings_context()?.format != NativeSettingsFormat::PostgresSettings
    {
        return None;
    }
    let read = crate::retained_synthesis::collected_evidence::settings_read(original).ok()?;
    read.configuration(original.source().target.database())
        .limitations
        .contains(&PostgresSettingsAdviceLimit::RecoveryMaintenanceInactive)
        .then_some(DerivedContextIssue::MaintenanceInactiveInRecovery)
}

pub(super) fn findings(
    original: &dyn OriginalProjection<NativeProjection>,
    context: &mut FindingContext<'_>,
) -> Result<Vec<DerivedFinding>> {
    let analysis = crate::retained_synthesis::collected_evidence::analyze_settings_original_impl(
        original,
        context.pipeline,
        context.engine,
    )?;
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
