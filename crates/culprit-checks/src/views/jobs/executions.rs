//! Pure native record classification shared by the jobs report, saved timeline and Gold adapter.
use super::*;
use culprit_core::{
    ChangeEvent, EventKind, EventSource, JobAcquisitionReference, JobExecution, JobExecutionAssessment,
    JobExecutionIdentity, JobExecutionKind, JobExecutionPlacement, JobExecutionProjection, JobExecutionReference,
    JobExecutionSourceCoverage, JobExecutionStatus, JobExecutionTime, MAX_JOB_EXECUTION_ENTRIES, locate_error,
};

pub(crate) type JobExecutionBuilder<'a> = Box<dyn FnOnce(&JobAcquisitionReference) -> Result<Vec<JobExecution>> + 'a>;

pub(crate) struct JobsReadDescriptor<'a> {
    pub primary_source: &'static str,
    pub context: &'a NativeReadContext,
    pub sources: &'a [StateSourceCoverage],
    pub observations: &'a [culprit_core::Observation],
    pub read_complete: bool,
    pub namespace_bytes: Result<Vec<u8>>,
    pub collect_entries: JobExecutionBuilder<'a>,
}

pub(crate) fn descriptor(read: &EngineFact) -> Option<JobsReadDescriptor<'_>> {
    crate::views::mssql::agent_jobs::descriptor(read)
        .or_else(|| crate::views::postgres::timescale_jobs::descriptor(read))
        .or_else(|| crate::views::mysql::event_jobs::descriptor(read))
}

fn invalid() -> Error {
    Error::invalid(t!("view.jobs.invalid"))
}

pub(super) fn project(read: &EngineFact, maximum: usize) -> Result<JobExecutionProjection> {
    let desc = descriptor(read).ok_or_else(|| locate_error!(invalid()))?;
    let acquisition = acquisition(&desc)?;
    let mut entries = (desc.collect_entries)(&acquisition)?;
    let mut identities = BTreeMap::new();
    for entry in &entries {
        *identities.entry(entry.reference.key()?).or_insert(0usize) += 1;
    }
    for entry in &mut entries {
        if identities.get(&entry.reference.key()?).copied().unwrap_or(0) > 1 {
            entry.placement = JobExecutionPlacement::AmbiguousNativeIdentity;
        }
    }
    let events = entries.iter().filter_map(event).collect::<Result<Vec<_>>>()?;
    let sources = desc
        .sources
        .iter()
        .map(|source| JobExecutionSourceCoverage {
            source: source.source.clone(),
            state: source.state,
            complete_scope: source.complete_scope,
            native_rows: source.records,
            observed_rows: desc.observations.iter().filter(|row| row.source == source.source).count() as u32,
            stopped: source.stopped,
            error_code: source.error_code,
        })
        .collect();
    let mut assessment = JobExecutionAssessment {
        read_complete: desc.read_complete,
        sources,
        run_records: 0,
        step_records: 0,
        error_records: 0,
        last_start_records: 0,
        active_window_records: 0,
        utc_placed_records: events.len() as u32,
        unplaced_records: (entries.len() - events.len()) as u32,
        omitted_entries: entries.len().saturating_sub(maximum.min(MAX_JOB_EXECUTION_ENTRIES)) as u32,
    };
    for entry in &entries {
        match entry.reference.native.kind() {
            JobExecutionKind::Run | JobExecutionKind::Summary => assessment.run_records += 1,
            JobExecutionKind::Step => assessment.step_records += 1,
            JobExecutionKind::ErrorRecord => assessment.error_records += 1,
            JobExecutionKind::LastStart => assessment.last_start_records += 1,
            JobExecutionKind::ActiveWindow => assessment.active_window_records += 1,
        }
    }
    entries.truncate(maximum.min(MAX_JOB_EXECUTION_ENTRIES));
    if !assessment.is_valid() {
        return Err(locate_error!(invalid()));
    }
    Ok(JobExecutionProjection { assessment, entries, events })
}

fn acquisition(desc: &JobsReadDescriptor<'_>) -> Result<JobAcquisitionReference> {
    let context = desc.context;
    let (member_id, process_generation) = match &context.partition {
        SourcePartition::Target => (None, None),
        SourcePartition::InstanceLocal { member, epoch } => (
            member.as_ref().map(SharedResourceIdentity::telemetry_id).transpose()?,
            epoch.as_ref().map(|value| digest(value.as_bytes())),
        ),
    };
    let namespace = desc.namespace_bytes.as_ref().map_err(|_| locate_error!(invalid()))?;
    Ok(JobAcquisitionReference {
        target_id: context.target.telemetry_id()?,
        member_id,
        process_generation,
        namespace: digest(namespace),
        observed_from: context.observed_from.clone(),
        observed_until: context.observed_until.clone(),
    })
}

pub(crate) fn reference(
    row: &culprit_core::Observation,
    acquisition: &JobAcquisitionReference,
    native: JobExecutionIdentity,
) -> JobExecutionReference {
    JobExecutionReference {
        acquisition: acquisition.clone(),
        source: row.source.to_string(),
        observation_key: row.key.clone(),
        native,
    }
}

fn event(entry: &JobExecution) -> Option<Result<ChangeEvent>> {
    match entry.placement {
        JobExecutionPlacement::Utc => {
            let JobExecutionTime::Utc { started_at, reported_until } = &entry.time else {
                return Some(Err(locate_error!(invalid())));
            };
            Some((|| {
                let subject = entry.reference.key()?;
                let job = entry.reference.native.job_id();
                let status = match entry.status {
                    JobExecutionStatus::Failed => "failed",
                    JobExecutionStatus::Succeeded => "succeeded",
                    _ => "unknown",
                };
                let mut event = ChangeEvent::new(
                    EventKind::JobExecution,
                    EventSource::Database,
                    &subject,
                    &canonical_time(started_at)?,
                    culprit_core::message!("view.jobs.execution.event.title", job = &job, status = status),
                )
                .detail(culprit_core::message!("view.jobs.execution.event.detail"));
                event.until = reported_until.as_deref().map(canonical_time).transpose()?;
                event.job_execution =
                    Some(culprit_core::JobExecutionEvent { reference: entry.reference.clone(), status: entry.status });
                Ok(event)
            })())
        }
        JobExecutionPlacement::SourceQualifiedWindow => {
            let Some((observed_from, observed_until)) =
                crate::views::mssql::agent_jobs::executions::active_window_bounds(&entry.time)
            else {
                return Some(Err(locate_error!(invalid())));
            };
            Some((|| {
                let subject = entry.reference.key()?;
                let job = entry.reference.native.job_id();
                let mut event = ChangeEvent::new(
                    EventKind::JobExecution,
                    EventSource::Database,
                    &subject,
                    &canonical_time(observed_from)?,
                    culprit_core::message!("view.jobs.execution.event.active_title", job = &job),
                )
                .detail(culprit_core::message!("view.jobs.execution.event.active_detail"))
                .until(&canonical_time(observed_until)?);
                event.job_execution =
                    Some(culprit_core::JobExecutionEvent { reference: entry.reference.clone(), status: entry.status });
                Ok(event)
            })())
        }
        _ => None,
    }
}

pub(crate) fn agent_status(native: i32) -> JobExecutionStatus {
    match native {
        0 => JobExecutionStatus::Failed,
        1 => JobExecutionStatus::Succeeded,
        2 => JobExecutionStatus::Retry,
        3 => JobExecutionStatus::Cancelled,
        4 => JobExecutionStatus::InProgress,
        _ => JobExecutionStatus::Unknown,
    }
}
