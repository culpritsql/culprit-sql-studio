//! SQL Server history and retained task-space context, derived from the same qualified answer.
use super::selection::Task;
use super::{TemporaryResourceAnswer, TemporaryResourceContribution, TemporaryResourceMechanism};
use crate::request_work::task_space::report::{TaskAllocationActivity, TaskSpaceReport};
use culprit_model::SourceState;
use culprit_model::{Result, error_detail::DeliveryProblem};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::activity::{ActivityLock, NativeSessionDetails, RequestPoint};
use culprit_protocol::derived_diagnosis::explanation::IncidentExplanation;
use culprit_protocol::derived_diagnosis::{CachedStatementEvidence, DerivedIncidentQuery};

const MAX_RETAINED_TASK_EXPLANATIONS: usize = 8;

impl TemporaryResourceAnswer {
    pub fn incident_history_words(&self) -> Vec<Message> {
        let mut reasons = vec![
            message!("view.tempdb_question.summary"),
            message!(
                "view.tempdb_question.clocks",
                original_from = MessageValue::Timestamp(self.basis_context.observed_from.clone()),
                original_until = MessageValue::Timestamp(self.basis_context.observed_until.clone()),
                result_from = MessageValue::Timestamp(self.result_context.observed_from.clone()),
                result_until = MessageValue::Timestamp(self.result_context.observed_until.clone())
            ),
            message!(
                "view.tempdb_question.coverage",
                state = MessageValue::keyword(match self.source_state {
                    SourceState::Collected => "collected",
                    SourceState::Empty => "empty",
                    SourceState::Partial => "partial",
                    SourceState::Unavailable => "unavailable",
                    SourceState::NotApplicable => "other",
                })
            ),
            message!("view.tempdb_question.counters"),
            message!("view.tempdb_question.role"),
            message!(
                "view.tempdb_question.checked",
                n = self.checked_task_context_count,
                count = MessageValue::Digits(self.checked_task_context_count.to_string())
            ),
            message!(
                "view.tempdb_question.receipts",
                n = self.observed_tasks,
                count = MessageValue::Digits(self.observed_tasks.to_string())
            ),
        ];
        reasons.extend(self.contributions.iter().map(contribution));
        reasons
    }

    /// Each selected point is an independently authenticated row from this answer.
    /// A sparse read may omit a candidate, but cannot supply an unchecked request.
    pub fn retained_explanation<N: NativeSessionDetails + Clone, L: ActivityLock, Cached: CachedStatementEvidence>(
        &self,
        report: TaskSpaceReport,
        tasks: &[Task<'_, RequestPoint<N, L>>],
    ) -> Result<IncidentExplanation<DerivedIncidentQuery<N, Cached>>> {
        let mut answer = IncidentExplanation::default();
        for &(receipt, task) in tasks {
            if !self.checked_task_contexts.contains(receipt)
                || super::super::operational::native_key(receipt, super::TASK_SPACE.id) != Some(task.key()?.as_str())
            {
                return Err(DeliveryProblem::Integrity.error());
            }
            let (_, request) = task.reported_task(&report)?;
            let request = request.ok_or_else(|| DeliveryProblem::Integrity.error())?;
            answer.candidates.push(request.bind(receipt)?);
        }
        let mut mechanisms = Vec::new();
        let mut actions = Vec::new();
        for entry in report
            .entries
            .iter()
            .filter(|entry| {
                matches!(
                    entry.activity,
                    TaskAllocationActivity::UserObjects
                        | TaskAllocationActivity::InternalObjects
                        | TaskAllocationActivity::Mixed
                ) || entry.current_request.is_some()
            })
            .take(MAX_RETAINED_TASK_EXPLANATIONS)
        {
            let word = entry.explanation.message();
            if !mechanisms.contains(&word) {
                mechanisms.push(word);
            }
            let word = entry.investigation.message();
            if !actions.contains(&word) {
                actions.push(word);
            }
        }
        if mechanisms.is_empty() && report.entries.is_empty() && self.source_state != SourceState::Collected {
            mechanisms.push(report.summary.message());
        }
        answer.mechanism = (!mechanisms.is_empty()).then(|| Message::sequence(mechanisms, "\n\n"));
        answer.action = (!actions.is_empty()).then(|| Message::sequence(actions, "\n\n"));
        answer.add_limits(report.limitations);
        Ok(answer)
    }
}

fn contribution(value: &TemporaryResourceContribution) -> Message {
    let state = match value {
        TemporaryResourceContribution::Observed { .. } => "observed",
        TemporaryResourceContribution::Unresolved { .. } => "other",
    };
    match value.mechanism() {
        TemporaryResourceMechanism::UserAllocations => {
            message!("view.tempdb_question.user", state = MessageValue::keyword(state))
        }
        TemporaryResourceMechanism::InternalAllocations => {
            message!("view.tempdb_question.internal", state = MessageValue::keyword(state))
        }
        TemporaryResourceMechanism::CleanupBoundary => {
            message!("view.tempdb_question.boundary", state = MessageValue::keyword(state))
        }
        TemporaryResourceMechanism::VersionProtection => {
            message!("view.tempdb_question.protection", state = MessageValue::keyword(state))
        }
        TemporaryResourceMechanism::VersionGeneration => message!("view.tempdb_question.generation"),
        TemporaryResourceMechanism::SpillOrEstimate => message!("view.tempdb_question.spill"),
        TemporaryResourceMechanism::ConcurrentReservations => message!("view.tempdb_question.reservations"),
        TemporaryResourceMechanism::DataCapacity => message!("view.tempdb_question.data_capacity"),
        TemporaryResourceMechanism::LogCapacity => message!("view.tempdb_question.log_capacity"),
        TemporaryResourceMechanism::AllocationLatch => message!("view.tempdb_question.latch"),
        TemporaryResourceMechanism::PhysicalIo => message!("view.tempdb_question.io"),
    }
}
