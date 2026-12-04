use crate::analysis::views::jobs::executions::{JobsReadDescriptor, reference};
use crate::analysis::views::jobs::{invalid, outcome};
use crate::{
    JobAcquisitionReference, JobEntry, JobEntryKind, JobExecution, JobExecutionDiagnostics, JobExecutionIdentity,
    JobExecutionLabel, JobExecutionLabelOrigin, JobExecutionPlacement, JobExecutionProjection, JobExecutionStatus,
    JobExecutionTime, JobsReport, MAX_JOB_EXECUTION_ENTRIES, SourceState,
    facts::{EngineFact, MysqlFact},
    telemetry::*,
};
use culprit_model::{Error, Result, locate_error, t};

pub(crate) mod executions;
pub(crate) mod mysql_events;

pub(crate) fn descriptor(fact: &EngineFact) -> Option<JobsReadDescriptor<'_>> {
    let EngineFact::Mysql(MysqlFact::ScheduledEvents { snapshot, read_complete }) = fact else {
        return None;
    };
    let namespace_bytes = serde_json::to_vec(&(MYSQL_SCHEDULED_EVENTS_SOURCE, snapshot.metadata.layout))
        .map_err(|_| locate_error!(invalid()));
    Some(JobsReadDescriptor {
        primary_source: MYSQL_SCHEDULED_EVENTS_SOURCE,
        context: &snapshot.context,
        sources: &snapshot.sources,
        observations: &snapshot.observations,
        read_complete: *read_complete,
        namespace_bytes,
        collect_entries: Box::new(move |acquisition| {
            let mut out = Vec::new();
            for row in &snapshot.observations {
                if let Some(entry) =
                    executions::entry(row, acquisition, snapshot.metadata.session_time_zone.as_deref())?
                {
                    out.push(entry);
                }
            }
            Ok(out)
        }),
    })
}

pub(crate) fn try_explain(
    fact: &EngineFact,
    max_entries: usize,
    executions: &JobExecutionProjection,
    access: crate::EngineAccess,
) -> Option<Result<JobsReport>> {
    let EngineFact::Mysql(MysqlFact::ScheduledEvents { snapshot, read_complete }) = fact else {
        return None;
    };
    Some(mysql_events::explain(snapshot, *read_complete, max_entries, executions.clone(), access))
}
