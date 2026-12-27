//! The troubles that SQL Server's own records show: tasks that wait for a worker, an old transaction, a lack of memory
//! and temporary space that a request holds.

use crate::{
    agent_jobs::AgentObservation,
    dataset::IncidentFamily as Family,
    diagnostic_signal::original::MssqlOriginalCondition,
    facts::MssqlFact,
    operations::transactions::cleared_boundary,
    own_scans::{ScanRow, ScanSource},
    request_work::compiler::focus::CompilerEvidence,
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
    diagnostic_revision::Moment,
    own_rows::{RowSource, RowView, StoredRow},
};
use serde::Serialize;
use std::collections::BTreeSet;

type Fact<Session, Lock, Source, Row> = MssqlFact<RequestPoint<Session, Lock>, Source, Row>;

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
                let waiting = <Self as OwnIncidents<Source, Row>>::extent(read, row)?.count?;
                (waiting > 0).then_some(MssqlOriginalCondition::WorkerQueue)
            }
            Family::TaskSpace => {
                let MssqlFact::TaskSpace(task) = row.own? else { return None };
                let (request, statement) = task.retaining_task_request::<Session, Lock>(&crate::ID)?;
                Some(MssqlOriginalCondition::TemporarySpace {
                    request: request.clone(),
                    statement_identity: statement.clone(),
                })
            }
            Family::MemoryFailures | Family::Cleanup => {
                row.own?.original_resource_condition().filter(|condition| condition.family() == Some(family))
            }
        }
    }

    /// A held cleanup and a queue of workers have the same words on every engine.
    fn meaning(
        _: Family,
        _: &IncidentRead<'_, Self, Source>,
        _: &[Option<RowView<'_, Self, Row>>],
        _: usize,
    ) -> Result<Option<RecordedMeaning>> {
        Ok(None)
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

    /// The task is still there and holds none of the space any more. All other rows only say what they find.
    fn is_over(family: Family, _: &IncidentRead<'_, Self, Source>, row: &RowView<'_, Self, Row>) -> bool {
        let Some(MssqlFact::TaskSpace(task)) = row.own else { return false };
        family == Family::TaskSpace && task.retained_bytes() == Some(0)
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
            Family::Cleanup | Family::MemoryFailures | Family::TaskSpace => None,
        }
    }

    fn failure(failed: LoggedFailure) -> Option<MssqlOriginalCondition> {
        let LoggedFailure { error, only_at, .. } = failed;
        Some(MssqlOriginalCondition::ExtendedEvent { error, only_at })
    }

    #[deny(clippy::wildcard_enum_match_arm)]
    fn moment(condition: &MssqlOriginalCondition, row: &RowView<'_, Self, Row>) -> Option<Moment> {
        match condition {
            MssqlOriginalCondition::ExtendedEvent { .. } => <Self as OwnConditions<Source, Row>>::logged_at(row),
            MssqlOriginalCondition::OutOfMemory => {
                let MssqlFact::MssqlOutOfMemory(event) = row.own? else { return None };
                Some(Moment::on_the_servers_clock(Some(&event.event_time_without_offset)))
            }
            MssqlOriginalCondition::WorkerQueue
            | MssqlOriginalCondition::CleanupBoundary { .. }
            | MssqlOriginalCondition::TemporarySpace { .. } => None,
        }
    }

    fn logged_at(row: &RowView<'_, Self, Row>) -> Option<Moment> {
        let MssqlFact::MssqlExtendedEvent(event) = row.own? else { return None };
        Some(crate::native_failures::extended_events::moment(event))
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
