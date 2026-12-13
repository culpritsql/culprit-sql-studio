//! Bind the selected configuration and job originals to the installed native interpreters.
use super::{EngineAccess, Result, RetainedAccess, SourceObservation, TelemetryRecord};
use crate::{JobExecutionIdentity, evidence::NativeProjection};
use culprit_evidence::original_projection::{
    OriginalProjection,
    changes::{ChangeRows, JobChanges},
    settings::Comparison,
};
use culprit_protocol::IncidentDatabaseSelector;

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
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    engine: RetainedAccess<'_>,
    rows: &mut ChangeRows<'_, JobExecutionIdentity>,
) -> Result<()> {
    let (previous, before, observed_after) = comparison.before();
    let (current, after, observed_until) = comparison.after();
    let roster = engine.roster();
    let previous = crate::retained_synthesis::collected_evidence::settings_snapshot_in(
        previous,
        before,
        observed_after,
        pipeline,
        roster,
    )?;
    let current = crate::retained_synthesis::collected_evidence::settings_snapshot_in(
        current,
        after,
        observed_until,
        pipeline,
        roster,
    )?;
    let database = current.identity.as_ref().map(IncidentDatabaseSelector::from_route).transpose()?;
    let owner = engine.owner();
    let access = EngineAccess::admitted(owner);
    access.require_owner(previous.server.engine.clone())?;
    access.require_owner(current.server.engine.clone())?;
    let changes = culprit_core::analysis::history_diff::diff_in(Some(&previous), &current, vec![], access);
    rows.settings(&comparison, database.as_ref(), changes)
}
