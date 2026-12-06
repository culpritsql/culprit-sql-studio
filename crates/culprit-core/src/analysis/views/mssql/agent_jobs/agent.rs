//! Bind SQL Server Agent snapshot observations to the owner's pure report renderer.
use super::{
    BTreeMap, JobEntry, JobEntryKind, JobExecutionProjection, JobsReport, MAX_JOB_EXECUTION_ENTRIES,
    MssqlAgentJobsSnapshot, Result, outcome,
};
use culprit_model::locate_error;
use culprit_mssql::agent_jobs::report::{self as owner, AgentEntryKind, AgentRowRef};

pub(crate) fn explain(
    read: &MssqlAgentJobsSnapshot,
    read_complete: bool,
    max_entries: usize,
    executions: JobExecutionProjection,
) -> Result<JobsReport> {
    if !read.is_valid_read(read_complete) {
        return Err(locate_error!(owner::invalid()));
    }
    let mut rows = read.observations.iter().collect::<Vec<_>>();
    rows.sort_by(|left, right| {
        (owner::priority(agent_row(&left.body)), &left.source, &left.key).cmp(&(
            owner::priority(agent_row(&right.body)),
            &right.source,
            &right.key,
        ))
    });
    let limit = max_entries.min(MAX_JOB_EXECUTION_ENTRIES);
    let entries = rows.iter().take(limit).map(|row| entry(row)).collect::<Result<Vec<_>>>()?;
    let mut counts = BTreeMap::<&str, usize>::new();
    for row in &read.observations {
        *counts.entry(&row.source).or_default() += 1;
    }
    let sources = read
        .sources
        .iter()
        .map(|source| outcome(source, counts.get(source.source.as_str()).copied().unwrap_or(0), read_complete))
        .collect::<Result<Vec<_>>>()?;
    let entries_limited = rows.len() > limit;
    let presented = owner::present_report(&read.metadata, read.observations.len(), read_complete, entries_limited);
    Ok(JobsReport {
        context: read.context.clone(),
        sources,
        read_complete,
        native_rows: read.sources.iter().map(|source| source.records).sum(),
        observed_rows: read.observations.len() as u32,
        entries_limited,
        title: presented.title,
        summary: presented.summary,
        limitations: presented.limitations,
        entries,
        executions,
    })
}

fn agent_row(fact: &crate::ObservationBody) -> Option<AgentRowRef<'_>> {
    match fact {
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlAgentJob(
            point,
        ))) => Some(AgentRowRef::Job(point)),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlAgentStep(
            point,
        ))) => Some(AgentRowRef::Step(point)),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlAgentHistory(point),
        )) => Some(AgentRowRef::History(point)),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlAgentContext(point),
        )) => Some(AgentRowRef::Context(point)),
        _ => None,
    }
}

fn entry(row: &crate::Observation) -> Result<JobEntry> {
    let presented = owner::present_entry(agent_row(&row.body).ok_or_else(|| locate_error!(owner::invalid()))?);
    let kind = match presented.kind {
        AgentEntryKind::State => JobEntryKind::State,
        AgentEntryKind::RetainedRun => JobEntryKind::RetainedRun,
        AgentEntryKind::RetainedStep => JobEntryKind::RetainedStep,
        AgentEntryKind::AgentContext => JobEntryKind::AgentContext,
    };
    JobEntry::from_observation(row, kind, presented.job_id, presented.section, presented.metrics)
}
