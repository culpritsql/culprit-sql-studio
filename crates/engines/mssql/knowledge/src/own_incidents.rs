//! The incidents that SQL Server's own captures hold: a database that a replica no longer moves, and a failed run of an
//! Agent job.

use crate::{
    agent_jobs::{AgentObservation, MssqlAgentHistory, incidents::AgentOriginal},
    diagnostic_incident::{MssqlDiagnosticIncident, MssqlIncidentFamily as Family},
    facts::MssqlFact,
    own_scans::{ScanRow, ScanSource},
    read_sources::resources::SCHEDULERS,
    replication::suspended::SuspendedCopy,
    request_work::compiler::focus::CompilerEvidence,
    resources::schedulers::waiting_for_a_worker,
};
use culprit_check_kit::{
    incident_limit::Extent,
    own_incidents::{CaptureContext, IncidentRead, IncidentRow, OwnIncidents, Recorded, ReplicaSample},
    own_replication::OwnReplication,
};
use culprit_model::i18n::Message;
use culprit_protocol::{
    DatasetFields,
    activity::{ActivityFocusSource, ActivityLock, RequestPoint, RequestSession},
    diagnostic_revision::WorkRow,
    own_rows::{RowSource, RowView, SharedBody, StoredRow},
    scheduler::SchedulerOriginal,
};
use serde::Serialize;
use std::convert::Infallible;

type Fact<Session, Lock, Source, Row> = MssqlFact<RequestPoint<Session, Lock>, Source, Row>;

fn agent_jobs<'a, Request, Read, Row, Source: RowSource<Row>>(
    read: &IncidentRead<'a, MssqlFact<Request, Read, Row>, Source>,
) -> Option<AgentOriginal<'a>> {
    let Recorded::Scope(MssqlFact::MssqlAgentJobsScope { metadata }) = read.recorded else { return None };
    metadata.original(SchedulerOriginal::of(read.source, read.source.operational_header()?)?)
}

/// How many tasks wait for a worker, and for how long if the server measures that. A database shows its queue, an instance
/// the queue of each scheduler. A count under another name is no such queue.
pub(crate) fn tasks_without_a_worker<Request, Read, Row: StoredRow>(
    row: &RowView<'_, MssqlFact<Request, Read, Row>, Row>,
) -> Option<Extent> {
    let source = row.row.sample().source.as_str();
    match (row.own, row.row.shared_body()) {
        (Some(MssqlFact::Queue(queue)), _) if row.row.is_valid() => queue.waiting_for_a_worker(source),
        (None, Some(SharedBody::Counters(sample))) if source == SCHEDULERS.id && row.row.is_valid() => {
            waiting_for_a_worker(sample)
        }
        _ => None,
    }
}

impl<Session, Lock, Source, Row> OwnIncidents<Source, Row> for Fact<Session, Lock, Source, Row>
where
    Session: RequestSession,
    Lock: ActivityLock,
    RequestPoint<Session, Lock>: Serialize,
    Source: RowSource<Row> + ScanSource<Row> + ActivityFocusSource,
    Row: ScanRow<Self> + AgentObservation + CompilerEvidence<Request = RequestPoint<Session, Lock>> + StoredRow,
{
    type Incident = MssqlDiagnosticIncident;

    fn families(read: &IncidentRead<'_, Self, Source>) -> &'static [Family] {
        match (&read.recorded, &read.dataset) {
            (Recorded::Nothing, DatasetFields::Replication) => &[Family::AvailabilityGroups],
            (Recorded::Scope(_), _) if agent_jobs(read).is_some() => &[Family::AgentJobs],
            _ => &[],
        }
    }

    fn incident(
        family: Family,
        read: &IncidentRead<'_, Self, Source>,
        row: &IncidentRow<'_, Self, Row>,
    ) -> Option<MssqlDiagnosticIncident> {
        match (family, row) {
            (Family::AvailabilityGroups, IncidentRow::Replica { source, sample: ReplicaSample::Own(own) }) => {
                SuspendedCopy::from_sample(own.replication_row()?, source)
                    .map(MssqlDiagnosticIncident::MovementSuspended)
            }
            (Family::AgentJobs, IncidentRow::Operational(row)) => {
                Some(MssqlDiagnosticIncident::AgentJobFailed(agent_jobs(read)?.failed_run(row.row)?.into()))
            }
            (Family::AvailabilityGroups | Family::AgentJobs, _) => None,
        }
    }

    fn incidents_of_all(
        family: Family,
        read: &IncidentRead<'_, Self, Source>,
        rows: &[Option<RowView<'_, Self, Row>>],
    ) -> Option<Vec<(usize, MssqlDiagnosticIncident)>> {
        match family {
            Family::AvailabilityGroups => None,
            Family::AgentJobs => {
                let rows = rows.iter().enumerate().filter_map(|(place, row)| Some((place, row.as_ref()?.row)));
                let failed = agent_jobs(read)?.failed_runs(rows).into_iter();
                Some(failed.map(|(place, run)| (place, MssqlDiagnosticIncident::AgentJobFailed(run))).collect())
            }
        }
    }

    fn still_says(
        _: &MssqlDiagnosticIncident,
        _: &IncidentRead<'_, Self, Source>,
        _: &IncidentRow<'_, Self, Row>,
    ) -> Option<bool> {
        None
    }

    fn dated_row<'a>(
        read: &IncidentRead<'_, Self, Source>,
        row: &IncidentRow<'a, Self, Row>,
    ) -> Option<&'a MssqlAgentHistory> {
        let IncidentRow::Operational(row) = row else { return None };
        agent_jobs(read)?.failed_run(row.row)
    }

    fn work(
        family: Family,
        read: &IncidentRead<'_, Self, Source>,
        row: &IncidentRow<'_, Self, Row>,
    ) -> Option<(Vec<String>, WorkRow)> {
        let (Family::AgentJobs, IncidentRow::Operational(row)) = (family, row) else { return None };
        let (job, says) = agent_jobs(read)?.work(row.row)?;
        Some((vec![job.to_owned()], says))
    }

    fn is_over(family: Family, _: &IncidentRead<'_, Self, Source>, row: &IncidentRow<'_, Self, Row>) -> bool {
        match (family, row) {
            (Family::AvailabilityGroups, IncidentRow::Replica { source, sample: ReplicaSample::Own(own) }) => {
                own.replication_row().is_some_and(|sample| sample.is_running_availability_movement(source))
            }
            // A failed run stays failed. The next good one only says that a failure after it is news.
            (Family::AvailabilityGroups | Family::AgentJobs, _) => false,
        }
    }

    fn verdict(
        _: &MssqlDiagnosticIncident,
        _: &IncidentRead<'_, Self, Source>,
        _: &IncidentRow<'_, Self, Row>,
    ) -> Option<Infallible> {
        None
    }

    fn detail(
        _: &MssqlDiagnosticIncident,
        _: &IncidentRead<'_, Self, Source>,
        _: &IncidentRow<'_, Self, Row>,
    ) -> Option<Message> {
        None
    }

    fn extent(_: &IncidentRead<'_, Self, Source>, row: &IncidentRow<'_, Self, Row>) -> Option<Extent> {
        let IncidentRow::Operational(row) = row else { return None };
        tasks_without_a_worker(row)
    }

    /// The Agent keeps the steps of a run beside the run itself.
    fn context<'a>(
        read: &IncidentRead<'a, Self, Source>,
        rows: Vec<Option<RowView<'a, Self, Row>>>,
        complete: bool,
    ) -> Option<Box<dyn CaptureContext + 'a>>
    where
        Self: 'a,
    {
        let rows = rows.into_iter().enumerate().filter_map(|(place, row)| Some((place, row?.row)));
        Some(Box::new(agent_jobs(read)?.failed_steps(complete, rows)?))
    }
}

#[cfg(test)]
mod tests;
