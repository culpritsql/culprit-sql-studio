//! Bind the selected configuration and job originals to the installed native interpreters.
use super::{Result, SourceObservation, TelemetryRecord};
use crate::{JobExecutionIdentity, evidence::NativeProjection};
use culprit_evidence::original_projection::{
    OriginalProjection,
    changes::{ChangeRows, JobChanges},
    settings::Comparison,
};

pub(super) fn jobs(
    primary: &dyn OriginalProjection<NativeProjection>,
) -> Result<Option<JobChanges<'_, TelemetryRecord, JobExecutionIdentity>>> {
    if !matches!(&primary.source().observation, SourceObservation::Snapshot { header: None, scope: Some(scope), .. } if scope.is_jobs_scope())
    {
        return Ok(None);
    }
    let read = crate::retained_synthesis::collected_resources::jobs::from_original(primary)?;
    let projection = culprit_core::analysis::jobs::execution_projection(&read)?;
    Ok(Some(JobChanges::from_primary(primary, projection)))
}

pub(super) fn settings(
    comparison: Comparison<'_, NativeProjection>,
    measurements: &[&str],
    rows: &mut ChangeRows<'_, JobExecutionIdentity>,
) -> Result<()> {
    let events = culprit_checks::views::history_diff::setting_changes(
        comparison.before(),
        comparison.after(),
        comparison.bounds(),
        measurements,
    );
    rows.settings(&comparison, events)
}
