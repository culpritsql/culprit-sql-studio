//! Ordinary configuration findings use native settings, the installed Pipeline and the common Gold rows.
use super::{Finding, FindingContext, Result, SubjectKind, TelemetryRecord};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::collected_evidence::settings::SettingsProjection;
use culprit_evidence::original_projection::OriginalProjection;
use culprit_evidence::original_projection::finding::FindingEvidence;
use culprit_protocol::{DiagnosticEvidenceRef, derived_diagnosis::DerivedFindingScope};

pub(super) fn findings(projection: SettingsProjection<'_>, context: &mut FindingContext<'_>) -> Result<()> {
    let original = projection.original();
    let analysis = projection.analyze(context.pipeline, context.engine)?;
    let native = crate::engines::native_spec(context.engine.owner());
    context.project(DerivedFindingScope::Settings, &analysis.report, &analysis.limitations, &[], |finding| {
        Ok(FindingEvidence { inputs: references(original, finding, native)?, query: None })
    })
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
