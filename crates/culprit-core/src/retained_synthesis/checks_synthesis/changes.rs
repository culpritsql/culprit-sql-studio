//! Bind the selected catalog, configuration and job originals to the installed native interpreters.
use super::{Result, SourceObservation, TelemetryRecord};
use crate::{JobExecutionIdentity, JobExecutionProjection, evidence::NativeProjection};
use culprit_evidence::original_projection::{
    SelectedOriginals,
    catalog::history::CatalogComparison,
    changes::{ChangePlan, SettingChanges},
    settings::Comparison,
};

pub(super) fn plan<'a>(
    selection: &SelectedOriginals<'a, TelemetryRecord>,
    history: Option<CatalogComparison<'a, TelemetryRecord>>,
    comparison: Option<Comparison<'a, TelemetryRecord>>,
    measurements: &[&str],
) -> Result<ChangePlan<'a, TelemetryRecord, JobExecutionIdentity>> {
    let settings = comparison.map(|comparison| {
        let events = culprit_checks::views::history_diff::setting_changes(
            comparison.before(),
            comparison.after(),
            comparison.bounds(),
            measurements,
        );
        SettingChanges { comparison, events }
    });
    let catalog =
        history.map(|pair| pair.interpret(culprit_checks::views::history_diff::catalog_change)).transpose()?;
    ChangePlan::select(selection, catalog, settings, jobs(selection.primary())?)
}

fn jobs(primary: &NativeProjection<'_>) -> Result<Option<JobExecutionProjection>> {
    if !matches!(&primary.source().observation, SourceObservation::Snapshot { header: None, scope: Some(scope), .. } if scope.is_jobs_scope())
    {
        return Ok(None);
    }
    let read = crate::retained_synthesis::collected_resources::jobs::from_original(primary)?;
    crate::analysis::jobs::execution_projection(&read).map(Some)
}
