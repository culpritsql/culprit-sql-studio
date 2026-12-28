//! Assess the complete recorded population before bounding the display. A native
//! clock and an unambiguous original execution are required for timeline placement.
use culprit_model::{
    Error, JobEntryRow, JobExecutionStatus, JobState, Result, StateSourceCoverage, UtcInstant,
    events::{ChangeEvent, EventKind, EventSource},
    identity::SharedResourceIdentity,
    locate_error, parse_utc_instant,
    plan::digest,
    reports::jobs::{
        JobAcquisitionReference, JobExecution, JobExecutionAssessment, JobExecutionEvent, JobExecutionKind,
        JobExecutionPlacement, JobExecutionProjection, JobExecutionSourceCoverage, MAX_JOB_EXECUTION_ENTRIES,
        MAX_JOB_EXECUTION_RECORDS, MAX_JOB_EXECUTION_SOURCES, NativeJobIdentity,
    },
    t,
    time::canonical_time,
};
use culprit_protocol::{NativeReadContext, SourcePartition};
use std::collections::BTreeMap;

mod recorded;
pub use recorded::{RecordedRuns, ScheduleView, view};

pub trait ExecutionTime {
    fn utc_window(&self) -> Option<(&str, Option<&str>)>;
    fn active_window_bounds(&self) -> Option<(&str, &str)>;
}

fn invalid() -> Error {
    Error::invalid(t!("view.jobs.invalid"))
}

pub(crate) type ActiveWindowEvent = fn(&str) -> Option<(culprit_model::i18n::Message, culprit_model::i18n::Message)>;

fn project<'a, Identity: NativeJobIdentity + Clone, Time: ExecutionTime, Diagnostics>(
    mut entries: Vec<JobExecution<Identity, Time, Diagnostics>>,
    coverage: &[StateSourceCoverage],
    observations: impl Iterator<Item = &'a str>,
    read_complete: bool,
    maximum: usize,
    active_window_event: ActiveWindowEvent,
) -> Result<JobExecutionProjection<Identity, Time, Diagnostics>> {
    let records = qualify_entries(&mut entries)?;
    let events = entries
        .iter()
        .zip(&records)
        .filter_map(|(entry, record)| event(entry, record, active_window_event))
        .collect::<Result<Vec<_>>>()?;
    let sources = source_coverage(coverage, observations)?;
    let mut assessment = JobExecutionAssessment {
        read_complete,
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
    for record in &records {
        match record.kind {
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

fn source_coverage<'a>(
    coverage: &[StateSourceCoverage],
    observations: impl Iterator<Item = &'a str>,
) -> Result<Vec<JobExecutionSourceCoverage>> {
    if coverage.is_empty() || coverage.len() > MAX_JOB_EXECUTION_SOURCES {
        return Err(locate_error!(invalid()));
    }
    let mut counts = BTreeMap::new();
    for (index, source) in observations.enumerate() {
        if index >= MAX_JOB_EXECUTION_RECORDS {
            return Err(locate_error!(invalid()));
        }
        *counts.entry(source).or_insert(0_u32) += 1;
    }
    let sources = coverage
        .iter()
        .map(|source| JobExecutionSourceCoverage {
            source: source.source.clone(),
            state: source.state,
            complete_scope: source.complete_scope,
            native_rows: source.records,
            observed_rows: counts.remove(source.source.as_str()).unwrap_or_default(),
            stopped: source.stopped,
            error_code: source.error_code,
        })
        .collect();
    if !counts.is_empty() {
        return Err(locate_error!(invalid()));
    }
    Ok(sources)
}

struct VerifiedExecution {
    key: String,
    kind: JobExecutionKind,
    job: String,
}

fn qualify_entries<Identity: NativeJobIdentity, Time, Diagnostics>(
    entries: &mut [JobExecution<Identity, Time, Diagnostics>],
) -> Result<Vec<VerifiedExecution>> {
    if entries.len() > MAX_JOB_EXECUTION_RECORDS {
        return Err(locate_error!(invalid()));
    }
    let records = entries
        .iter()
        .map(|entry| {
            let (key, subject) = entry.reference.verified()?;
            Ok(VerifiedExecution { key, kind: subject.kind, job: subject.id.into_owned() })
        })
        .collect::<Result<Vec<_>>>()?;
    let mut positions = BTreeMap::new();
    for (index, record) in records.iter().enumerate() {
        if let Some(previous) = positions.insert(&record.key, index) {
            entries[previous].placement = JobExecutionPlacement::AmbiguousNativeIdentity;
            entries[index].placement = JobExecutionPlacement::AmbiguousNativeIdentity;
        }
    }
    Ok(records)
}

fn acquisition(context: &NativeReadContext, namespace: &[u8]) -> Result<JobAcquisitionReference> {
    let (member_id, process_generation) = match &context.partition {
        SourcePartition::Target => (None, None),
        SourcePartition::InstanceLocal { member, epoch } => (
            member.as_ref().map(SharedResourceIdentity::telemetry_id).transpose()?,
            epoch.as_ref().map(|value| digest(value.as_bytes())),
        ),
    };
    Ok(JobAcquisitionReference {
        target_id: context.target.telemetry_id()?,
        member_id,
        process_generation,
        namespace: digest(namespace),
        observed_from: context.observed_from.clone(),
        observed_until: context.observed_until.clone(),
    })
}

fn matches_events<Identity: NativeJobIdentity + PartialEq, Time: ExecutionTime, Diagnostics>(
    expected: &JobAcquisitionReference,
    mut entries: Vec<JobExecution<Identity, Time, Diagnostics>>,
    events: &[&ChangeEvent<Identity>],
) -> Result<bool> {
    let records = qualify_entries(&mut entries)?;
    let by_observation = execution_index(&entries);
    for event in events {
        if !event.job_execution_is_valid() {
            return Ok(false);
        }
        let Some(job) = &event.job_execution else { return Ok(false) };
        let actual = &job.reference.acquisition;
        let key = (job.reference.source.as_str(), job.reference.observation_key.as_str());
        let Some(&Some(index)) = by_observation.get(&key) else { return Ok(false) };
        let entry = &entries[index];
        if expected.target_id != actual.target_id
            || expected.namespace != actual.namespace
            || expected.member_id != actual.member_id
            || expected.process_generation != actual.process_generation
            || !same_instant(&expected.observed_from, &actual.observed_from)
            || !same_instant(&expected.observed_until, &actual.observed_until)
            || entry.reference.native != job.reference.native
            || entry.status != job.status
        {
            return Ok(false);
        }
        let Some((at, until)) = event_bounds(entry)? else { return Ok(false) };
        let matching_end = match (event.until.as_deref(), until.as_deref()) {
            (Some(actual), Some(expected)) => same_instant(actual, expected),
            (None, None) => true,
            _ => false,
        };
        if !same_instant(&event.at, &at)
            || !matching_end
            || event.id != format!("{}:{}:{at}", EventKind::JobExecution.slug(), records[index].key)
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn same_instant(a: &str, b: &str) -> bool {
    parse_utc_instant(a).ok().zip(parse_utc_instant(b).ok()).is_some_and(|(a, b)| a == b)
}

fn event_bounds<Identity, Time: ExecutionTime, Diagnostics>(
    entry: &JobExecution<Identity, Time, Diagnostics>,
) -> Result<Option<(String, Option<String>)>> {
    match entry.placement {
        JobExecutionPlacement::Utc => {
            let Some((started_at, reported_until)) = entry.time.utc_window() else {
                return Err(locate_error!(invalid()));
            };
            Ok(Some((canonical_time(started_at)?, reported_until.map(canonical_time).transpose()?)))
        }
        JobExecutionPlacement::SourceQualifiedWindow => {
            let Some((observed_from, observed_until)) = entry.time.active_window_bounds() else {
                return Err(locate_error!(invalid()));
            };
            Ok(Some((canonical_time(observed_from)?, Some(canonical_time(observed_until)?))))
        }
        _ => Ok(None),
    }
}

fn event<Identity: NativeJobIdentity + Clone, Time: ExecutionTime, Diagnostics>(
    entry: &JobExecution<Identity, Time, Diagnostics>,
    record: &VerifiedExecution,
    active_window_event: ActiveWindowEvent,
) -> Option<Result<ChangeEvent<Identity>>> {
    let (at, until) = match event_bounds(entry) {
        Ok(bounds) => bounds?,
        Err(error) => return Some(Err(error)),
    };
    let job = &record.job;
    let (title, detail) = if entry.placement == JobExecutionPlacement::SourceQualifiedWindow {
        let Some(messages) = active_window_event(job) else {
            return Some(Err(locate_error!(invalid())));
        };
        messages
    } else {
        let status = match entry.status {
            JobExecutionStatus::Failed => "failed",
            JobExecutionStatus::Succeeded => "succeeded",
            _ => "unknown",
        };
        (
            culprit_model::message!(
                "view.jobs.execution.event.title",
                job = job,
                status = culprit_model::i18n::MessageValue::keyword(status)
            ),
            culprit_model::message!("view.jobs.execution.event.detail"),
        )
    };
    let mut event =
        ChangeEvent::new(EventKind::JobExecution, EventSource::Database, &record.key, &at, title).detail(detail);
    event.until = until;
    event.job_execution = Some(JobExecutionEvent { reference: entry.reference.clone(), status: entry.status });
    Some(Ok(event))
}

pub fn place_executions<'a, Identity, Time: ExecutionTime, Diagnostics>(
    rows: impl IntoIterator<Item = &'a mut JobEntryRow>,
    executions: &[JobExecution<Identity, Time, Diagnostics>],
) -> Result<()> {
    let by_observation = execution_index(executions);
    for row in rows {
        let key = (row.source.as_str(), row.observation_key.as_str());
        if let Some(&Some(index)) = by_observation.get(&key) {
            (row.state, row.occurred_at) = placement(&executions[index])?;
        }
    }
    Ok(())
}

type ObservationIndex<'a> = BTreeMap<(&'a str, &'a str), Option<usize>>;
fn execution_index<Identity, Time, Diagnostics>(
    entries: &[JobExecution<Identity, Time, Diagnostics>],
) -> ObservationIndex<'_> {
    let mut exact = BTreeMap::new();
    for (index, entry) in entries.iter().enumerate() {
        let key = (entry.reference.source.as_str(), entry.reference.observation_key.as_str());
        exact.entry(key).and_modify(|previous| *previous = None).or_insert(Some(index));
    }
    exact
}

fn placement<Identity, Time: ExecutionTime, Diagnostics>(
    execution: &JobExecution<Identity, Time, Diagnostics>,
) -> Result<(Option<JobState>, Option<UtcInstant>)> {
    if execution.placement == JobExecutionPlacement::AmbiguousNativeIdentity {
        return Ok((None, None));
    }
    let occurred = match (&execution.placement, execution.time.utc_window()) {
        (JobExecutionPlacement::Utc, Some((started_at, _))) => Some(UtcInstant::parse(started_at)?),
        _ => None,
    };
    let state = match execution.status {
        JobExecutionStatus::Failed => Some(JobState::Failed),
        JobExecutionStatus::Succeeded => Some(JobState::Succeeded),
        JobExecutionStatus::Cancelled => Some(JobState::Cancelled),
        JobExecutionStatus::InProgress => Some(JobState::Running),
        JobExecutionStatus::Retry | JobExecutionStatus::Unknown => None,
    };
    Ok((state, occurred))
}

#[cfg(test)]
mod tests;
