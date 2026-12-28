//! What SQL Server Agent recorded.
use crate::{
    agent_jobs::{
        AgentObservation, AgentRowRef, MssqlAgentJobsMetadata,
        recorded::{AgentRunDiagnostics, AgentRunIdentity, AgentRunTime, qualified_active_bounds},
        report,
    },
    facts::MssqlFact,
};
use culprit_check_kit::own_schedule::{OwnRun, OwnSchedule, ReportScope, ScheduleRead, ScheduleReport};
use culprit_model::Result;

impl<Request, Source, Row> OwnSchedule<Row> for MssqlFact<Request, Source, Row>
where
    Row: AgentObservation + 'static,
{
    type Metadata = MssqlAgentJobsMetadata;
    type Identity = AgentRunIdentity;
    type Time = AgentRunTime;
    type Diagnostics = AgentRunDiagnostics;

    fn schedule(&self) -> Option<ScheduleRead<'_, MssqlAgentJobsMetadata, Row>> {
        let Self::AgentJobs { snapshot, read_complete } = self else { return None };
        Some(ScheduleRead { snapshot, complete: *read_complete })
    }

    fn namespace(metadata: &MssqlAgentJobsMetadata) -> Result<Vec<u8>> {
        metadata.execution_namespace()
    }

    fn runs<'a>(read: &ScheduleRead<'a, MssqlAgentJobsMetadata, Row>) -> Result<Vec<(&'a Row, OwnRun<Self, Row>)>> {
        // The Agent's own rows before and after the read say how long a job that still runs was seen.
        let window = qualified_active_bounds(read.snapshot, read.complete);
        let mut runs = Vec::new();
        for row in &read.snapshot.observations {
            let run = match row.agent_sample().map(|sample| sample.row) {
                Some(AgentRowRef::History(point)) => Some(point.recorded_execution()),
                Some(AgentRowRef::Job(point)) => point.active_execution(window.as_ref())?,
                _ => None,
            };
            runs.extend(run.map(|run| (row, run)));
        }
        Ok(runs)
    }

    fn active_window_event(job: &str) -> Option<(culprit_model::i18n::Message, culprit_model::i18n::Message)> {
        Some((
            culprit_model::message!("view.jobs.execution.event.active_title", job = job),
            culprit_model::message!("view.jobs.execution.event.active_detail"),
        ))
    }

    fn report(read: &ScheduleRead<'_, MssqlAgentJobsMetadata, Row>, scope: &ReportScope<'_>) -> Result<ScheduleReport> {
        report::present(read, scope.limit)
    }
}
