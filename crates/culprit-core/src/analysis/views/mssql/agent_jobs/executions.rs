//! Bind SQL Server Agent execution rows to the owner's active-window qualification.
use super::{
    JobAcquisitionReference, JobExecution, JobExecutionDiagnostics, JobExecutionIdentity, JobExecutionLabel,
    JobExecutionLabelOrigin, JobExecutionPlacement, JobExecutionStatus, JobExecutionTime, MssqlAgentJobsSnapshot,
    Result, reference,
};
use culprit_mssql::agent_jobs::report::{self as owner, QualifiedAgentWindow};

pub(crate) fn qualified_active_bounds(
    snapshot: &MssqlAgentJobsSnapshot,
    read_complete: bool,
) -> Option<QualifiedAgentWindow> {
    let contexts = snapshot.observations.iter().filter_map(|row| match &row.body {
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlAgentContext(point),
        )) => Some(point.as_ref()),
        _ => None,
    });
    owner::qualified_active_bounds(&snapshot.metadata, contexts, read_complete)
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
            let Some(active) = owner::qualify_active_job(point, qualified_window)? else {
                return Ok(None);
            };
            let Some(activity) = point.activity.as_ref() else {
                return Ok(None);
            };
            Ok(Some(JobExecution {
                reference: reference(
                    row,
                    acquisition,
                    JobExecutionIdentity::MssqlAgentActive {
                        job_id: point.job_id.clone(),
                        agent_session_id: activity.agent_session_id.clone(),
                        started_without_offset: active.started_without_offset.clone(),
                    },
                ),
                status: JobExecutionStatus::InProgress,
                label: Some(JobExecutionLabel {
                    text: point.name.clone(),
                    origin: JobExecutionLabelOrigin::CurrentDefinition,
                }),
                time: JobExecutionTime::MssqlAgentActive {
                    observed_from: active.observed_from,
                    observed_at: active.observed_at,
                    observed_until: active.observed_until,
                    started_without_offset: active.started_without_offset,
                    last_executed_step_id: activity.last_executed_step_id.clone(),
                    last_executed_step_without_offset: activity.last_executed_step_without_offset.clone(),
                },
                diagnostics: JobExecutionDiagnostics::Unavailable,
                placement: if active.qualified {
                    JobExecutionPlacement::SourceQualifiedWindow
                } else {
                    JobExecutionPlacement::NativeLocal
                },
            }))
        }
        _ => Ok(None),
    }
}
