//! Ordinary configuration findings use native settings, the installed Pipeline and the common Gold rows.
use super::{Finding, FindingContext, Result, SubjectKind, TelemetryRecord};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::collected_evidence::settings::SettingsProjection;
use culprit_evidence::original_projection::finding::{FindingEvidence, FindingLinks};
use culprit_protocol::derived_diagnosis::DerivedFindingScope;
use culprit_protocol::settings::SettingObservation;

pub(super) fn findings(projection: SettingsProjection<'_>, context: &mut FindingContext<'_>) -> Result<()> {
    let original = projection.original();
    let analysis = projection.analyze(context.pipeline, context.engine)?;
    let proves = crate::own_policies(&context.engine.owner().id()).settings.proves;
    context.project(DerivedFindingScope::Settings, &analysis.report, &analysis.limitations, &[], |finding| {
        references(original, finding, proves).map(FindingEvidence::of_rows)
    })
}

fn references(
    original: &NativeProjection<'_>,
    finding: &Finding,
    proves: fn(&SettingObservation, &str) -> bool,
) -> Result<FindingLinks> {
    if finding.subject.kind != SubjectKind::Setting {
        return Ok(FindingLinks::default());
    }
    let rows = original.records().iter().enumerate().filter(|(_, row)| {
        matches!(&row.row().record, TelemetryRecord::Setting(setting)
            if proves(setting, &finding.subject.name))
    });
    FindingLinks::first(rows.map(|(position, _)| original.reference(position)))
}
