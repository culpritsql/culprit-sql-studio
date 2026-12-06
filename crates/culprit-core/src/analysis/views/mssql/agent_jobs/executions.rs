use super::{
    JobAcquisitionReference, JobExecution, JobExecutionDiagnostics, JobExecutionIdentity, JobExecutionLabel,
    JobExecutionLabelOrigin, JobExecutionPlacement, JobExecutionStatus, JobExecutionTime, MssqlAgentAvailability,
    MssqlAgentContextBound, MssqlAgentJobsSnapshot, MssqlAgentMetadataRecheck, MssqlAgentObject, ObservationBounds,
    Result, canonical_time, invalid, reference,
};
use culprit_model::locate_error;

pub(crate) struct QualifiedAgentWindow {
    pub agent_session_id: String,
    pub observed_from: String,
    pub observed_until: String,
}

/// Active SQL Server Agent job rows remain in `sysjobactivity` with `stop_execution_date IS NULL` even if Agent stops
/// or restarts. Only a complete, unchanged read bracketed by the same running Agent session and running Agent service
/// rows qualifies the UTC observation window `[observed_from, observed_until]`.
pub(crate) fn qualified_active_bounds(
    snapshot: &MssqlAgentJobsSnapshot,
    read_complete: bool,
) -> Option<QualifiedAgentWindow> {
    if !read_complete
        || snapshot.metadata.availability != MssqlAgentAvailability::Supported
        || snapshot.metadata.recheck != MssqlAgentMetadataRecheck::Unchanged
        || ![MssqlAgentObject::Jobs, MssqlAgentObject::Activity, MssqlAgentObject::Sessions, MssqlAgentObject::Services]
            .into_iter()
            .all(|object| snapshot.metadata.available(object))
    {
        return None;
    }
    let before = snapshot.observations.iter().find_map(|row| match &row.body {
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlAgentContext(point),
        )) if point.bound == MssqlAgentContextBound::Before => Some(point.as_ref()),
        _ => None,
    })?;
    let after = snapshot.observations.iter().find_map(|row| match &row.body {
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlAgentContext(point),
        )) if point.bound == MssqlAgentContextBound::After => Some(point.as_ref()),
        _ => None,
    })?;
    let session = before.session.as_ref().filter(|session| after.session.as_ref() == Some(*session))?;
    if before.services_limited
        || after.services_limited
        || before.services.is_empty()
        || before.services != after.services
        || !before.services.iter().all(|service| service.status == Some(4))
    {
        return None;
    }
    let observed_from = canonical_time(before.observed_at.as_str()).ok()?;
    let observed_until = canonical_time(after.observed_at.as_str()).ok()?;
    ObservationBounds::new(&observed_from, &observed_until)?;
    Some(QualifiedAgentWindow { agent_session_id: session.session_id.clone(), observed_from, observed_until })
}

pub(crate) fn entry(
    row: &crate::Observation,
    acquisition: &JobAcquisitionReference,
    qualified_window: Option<&QualifiedAgentWindow>,
) -> Result<Option<JobExecution>> {
    match &row.body {
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlAgentHistory(point),
        )) => Ok(Some(JobExecution {
            reference: reference(
                row,
                acquisition,
                JobExecutionIdentity::MssqlAgentHistory {
                    job_id: point.job_id.clone(),
                    history_id: point.instance_id.clone(),
                    step_id: point.step_id.clone(),
                    run_date: point.run_date.clone(),
                    run_time: point.run_time.clone(),
                },
            ),
            status: point.execution_status(),
            label: point.execution_label(),
            time: JobExecutionTime::MssqlLocal {
                run_date: point.run_date.clone(),
                run_time: point.run_time.clone(),
                run_duration: point.run_duration.clone(),
                started_without_offset: point.local_start(),
                duration_seconds: point.duration_seconds(),
                history_written_time: point.execution_status() == JobExecutionStatus::InProgress,
            },
            diagnostics: JobExecutionDiagnostics::Mssql {
                sql_message_id: point.sql_message_id.clone(),
                sql_severity: point.sql_severity.clone(),
                retries_attempted: point.retries_attempted.clone(),
                native_status: point.run_status,
            },
            placement: JobExecutionPlacement::NativeLocal,
        })),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlAgentJob(
            point,
        ))) => {
            let Some(activity) = point.activity.as_ref() else {
                return Ok(None);
            };
            let Some(started_without_offset) =
                activity.started_without_offset.as_ref().filter(|_| activity.stopped_without_offset.is_none())
            else {
                return Ok(None);
            };
            let observed_at = canonical_time(point.observed_at.as_str()).map_err(|_| locate_error!(invalid()))?;
            let qualified = qualified_window.filter(|window| {
                window.agent_session_id == activity.agent_session_id
                    && ObservationBounds::new(&window.observed_from, &observed_at).is_some()
                    && ObservationBounds::new(&observed_at, &window.observed_until).is_some()
            });
            Ok(Some(JobExecution {
                reference: reference(
                    row,
                    acquisition,
                    JobExecutionIdentity::MssqlAgentActive {
                        job_id: point.job_id.clone(),
                        agent_session_id: activity.agent_session_id.clone(),
                        started_without_offset: started_without_offset.clone(),
                    },
                ),
                status: JobExecutionStatus::InProgress,
                label: Some(JobExecutionLabel {
                    text: point.name.clone(),
                    origin: JobExecutionLabelOrigin::CurrentDefinition,
                }),
                time: JobExecutionTime::MssqlAgentActive {
                    observed_from: qualified.map(|window| window.observed_from.clone()),
                    observed_at,
                    observed_until: qualified.map(|window| window.observed_until.clone()),
                    started_without_offset: started_without_offset.clone(),
                    last_executed_step_id: activity.last_executed_step_id.clone(),
                    last_executed_step_without_offset: activity.last_executed_step_without_offset.clone(),
                },
                diagnostics: JobExecutionDiagnostics::Unavailable,
                placement: if qualified.is_some() {
                    JobExecutionPlacement::SourceQualifiedWindow
                } else {
                    JobExecutionPlacement::NativeLocal
                },
            }))
        }
        _ => Ok(None),
    }
}
