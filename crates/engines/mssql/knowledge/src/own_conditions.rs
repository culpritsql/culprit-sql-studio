//! The troubles that SQL Server's own records show: tasks that wait for a worker, an old transaction, a lack of memory
//! and temporary space that a request holds.

use crate::{
    agent_jobs::AgentObservation,
    dataset::IncidentFamily as Family,
    diagnostic_signal::original::MssqlOriginalCondition,
    facts::MssqlFact,
    native_failures::extended_events::LoggedEvent,
    operations::transactions::cleared_boundary,
    own_scans::{ScanRow, ScanSource},
    recorded_troubles::{self, RecordedCase},
    request_work::{compiler::focus::CompilerEvidence, task_space::HeldTemporarySpace},
    resources::schedulers::WorkerQueue,
};
use culprit_check_kit::{
    incident_limit::{LoggedFailure, is_empty_queue},
    own_conditions::{ConditionFamily, OwnCondition, OwnConditions, RecordedMeaning},
    own_incidents::{IncidentRead, OwnIncidents},
};
use culprit_model::{MeasurementScope, Result};
use culprit_protocol::{
    CollectionTarget, DiagnosticInputIneligibility, SourcePartition,
    activity::{ActivityFocusSource, ActivityIndex, ActivityLock, RequestPoint, RequestSession},
    derived_diagnosis::responsibility::Named,
    diagnostic_revision::Moment,
    own_rows::{RowSource, RowView, StoredRow},
};
use serde::Serialize;
use std::collections::BTreeSet;

type Fact<Session, Lock, Source, Row> = MssqlFact<RequestPoint<Session, Lock>, Source, Row>;

/// What a row shows by itself, in a capture of this family.
fn shown_alone<Request, Read, Row>(
    family: Family,
    fact: &MssqlFact<Request, Read, Row>,
) -> Option<MssqlOriginalCondition> {
    let (condition, _) = MssqlOriginalCondition::shown_by(fact)?;
    (condition.family() == Some(family)).then_some(condition)
}

impl ConditionFamily for Family {
    fn qualify(
        self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        _: &str,
    ) -> std::result::Result<MeasurementScope, DiagnosticInputIneligibility> {
        Family::qualify(self, target, partition)
    }

    fn names_executions(self, _: &CollectionTarget, _: &str) -> bool {
        false
    }
}

impl<Session, Lock, Source, Row> OwnConditions<Source, Row> for Fact<Session, Lock, Source, Row>
where
    Session: RequestSession,
    Lock: ActivityLock,
    RequestPoint<Session, Lock>: Serialize,
    Source: RowSource<Row> + ScanSource<Row> + ActivityFocusSource,
    Row: ScanRow<Self> + AgentObservation + CompilerEvidence<Request = RequestPoint<Session, Lock>> + StoredRow,
{
    type Condition = MssqlOriginalCondition;

    fn family(read: &IncidentRead<'_, Self, Source>) -> Option<Family> {
        Family::for_dataset(read.dataset, &crate::ID)
    }

    fn condition(
        family: Family,
        read: &IncidentRead<'_, Self, Source>,
        row: &RowView<'_, Self, Row>,
    ) -> Option<MssqlOriginalCondition> {
        match family {
            Family::WorkerQueues => {
                let waiting = <Self as OwnIncidents<Source, Row>>::extent(read, row)
                    .and_then(|waiting| (WorkerQueue::KIND.shown_by)(&waiting));
                waiting.map(|_| MssqlOriginalCondition::WorkerQueue).or_else(|| shown_alone(family, row.own?))
            }
            Family::TaskSpace => {
                let MssqlFact::TaskSpace(task) = row.own? else { return None };
                let (request, statement) = task.retaining_task_request::<Session, Lock>(&crate::ID)?;
                Some(MssqlOriginalCondition::TemporarySpace(HeldTemporarySpace {
                    request: request.clone(),
                    statement_identity: statement.clone(),
                }))
            }
            Family::MemoryFailures | Family::Cleanup | Family::DamagedPages => shown_alone(family, row.own?),
        }
    }

    fn meaning(
        family: Family,
        read: &IncidentRead<'_, Self, Source>,
        rows: &[Option<RowView<'_, Self, Row>>],
        place: usize,
    ) -> Result<Option<RecordedMeaning>> {
        let row = rows.get(place).and_then(Option::as_ref);
        let shown = row.and_then(|row| <Self as OwnConditions<Source, Row>>::condition(family, read, row));
        Ok(shown.and_then(|condition| condition.meaning()))
    }

    /// A session whose generation the server didn't confirm says nothing about who holds the space.
    fn left_out(
        family: Family,
        _: &IncidentRead<'_, Self, Source>,
        rows: &[Option<RowView<'_, Self, Row>>],
    ) -> Result<BTreeSet<usize>> {
        if family != Family::TaskSpace {
            return Ok(BTreeSet::new());
        }
        let requests = || {
            rows.iter().enumerate().filter_map(|(place, row)| {
                let MssqlFact::TaskSpace(task) = row.as_ref()?.own? else { return None };
                Some((place, task.request.as_ref()?))
            })
        };
        let refused = ActivityIndex::observed_generation_refusals(requests().map(|(_, request)| request), |request| {
            request.has_session_generation_authority_for_profile(&culprit_mssql_portable::PROFILE)
        })?;
        Ok(requests().filter(|(_, request)| refused.contains(&request.key.session)).map(|(place, _)| place).collect())
    }

    /// The task is still there and holds none of the space any more.
    fn is_over(family: Family, _: &IncidentRead<'_, Self, Source>, row: &RowView<'_, Self, Row>) -> bool {
        match (family, row.own) {
            (Family::TaskSpace, Some(MssqlFact::TaskSpace(task))) => task.retained_bytes() == Some(0),
            (_, Some(fact)) => MssqlOriginalCondition::is_over_in(family, fact),
            (_, None) => false,
        }
    }

    /// One row says who holds the cleanup back. The queue of a server can lie in many rows.
    fn cleared<'a>(
        family: Family,
        read: &IncidentRead<'_, Self, Source>,
        rows: &[Option<RowView<'a, Self, Row>>],
    ) -> Option<&'a str> {
        let source = |row: &RowView<'a, Self, Row>| StoredRow::sample(row.row).source.as_str();
        match family {
            Family::Cleanup if rows.iter().all(Option::is_some) => {
                let boundaries = rows.iter().flatten().filter_map(|row| {
                    let MssqlFact::MssqlCleanupHorizon(boundary) = row.own? else { return None };
                    Some((source(row), boundary))
                });
                cleared_boundary(&crate::ID, &read.source.operational_header()?.sources, boundaries)
            }
            Family::WorkerQueues => {
                let part = |row| Some((source(row), <Self as OwnIncidents<Source, Row>>::extent(read, row)?));
                let parts: Vec<_> = rows.iter().flatten().filter_map(part).collect();
                let queue = parts.first()?.0;
                is_empty_queue(parts.into_iter().map(|(_, waiting)| waiting)).then_some(queue)
            }
            Family::Cleanup | Family::MemoryFailures | Family::TaskSpace | Family::DamagedPages => None,
        }
    }

    fn failure(failed: LoggedFailure) -> Option<MssqlOriginalCondition> {
        (LoggedEvent::KIND.shown_by)(&failed)?;
        let LoggedFailure { error, only_at, .. } = failed;
        Some(MssqlOriginalCondition::ExtendedEvent(LoggedEvent { error, only_at }))
    }

    fn moment(condition: &MssqlOriginalCondition, row: &RowView<'_, Self, Row>) -> Option<Moment> {
        condition.moment_in(row.own?)
    }

    fn names(condition: &MssqlOriginalCondition, row: &RowView<'_, Self, Row>) -> Vec<Named> {
        row.own.map(|fact| condition.names_in(fact)).unwrap_or_default()
    }

    fn logged_at(row: &RowView<'_, Self, Row>) -> Option<Moment> {
        recorded_troubles::logged_at(row.own?)
    }

    fn execution_lookup(
        _: &MssqlOriginalCondition,
        _: &IncidentRead<'_, Self, Source>,
        _: &RowView<'_, Self, Row>,
    ) -> Option<Self> {
        None
    }

    fn selects_execution(&self, _: &CollectionTarget) -> bool {
        false
    }
}
