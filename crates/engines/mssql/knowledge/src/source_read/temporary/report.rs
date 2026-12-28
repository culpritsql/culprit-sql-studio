//! SQL Server history and retained task-space context, derived from the same qualified answer.
use super::selection::Task;
use super::{TemporaryResourceAnswer, TemporaryResourceContribution, TemporaryResourceMechanism};
use crate::request_work::task_space::report::{TaskAllocationActivity, TaskSpaceReport};
use culprit_model::SourceState;
use culprit_model::{Result, derived_diagnosis::DerivedClaimKind, error_detail::DeliveryProblem};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::activity::{ActivityLock, NativeSessionDetails, RequestPoint};
use culprit_protocol::derived_diagnosis::explanation::IncidentExplanation;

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
    pub fn retained_explanation<N: NativeSessionDetails, L: ActivityLock>(
        &self,
        report: TaskSpaceReport,
        tasks: &[Task<'_, RequestPoint<N, L>>],
    ) -> Result<IncidentExplanation> {
        let mut answer = IncidentExplanation::default();
        for &(receipt, task) in tasks {
            if !self.checked_task_contexts.contains(receipt)
                || super::super::operational::native_key(receipt, super::TASK_SPACE.id) != Some(task.key()?.as_str())
            {
                return Err(DeliveryProblem::Integrity.error());
            }
            let task = task.participant(&report, receipt)?.ok_or_else(|| DeliveryProblem::Integrity.error())?;
            answer.participants.add(task)?;
        }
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
            answer.claim(DerivedClaimKind::Observed, entry.explanation.message());
            let word = entry.investigation.message();
            if !actions.contains(&word) {
                actions.push(word);
            }
        }
        if report.entries.is_empty() && self.source_state != SourceState::Collected {
            answer.add_limitation(report.summary.message());
        }
        answer.action = (!actions.is_empty()).then(|| Message::sequence(actions, "\n\n"));
        answer.add_limits(report.limitations);
        Ok(answer)
    }

    pub fn explained_from<'r, N: NativeSessionDetails + 'r, L: ActivityLock + 'r>(
        &self,
        report: TaskSpaceReport,
        mut task_at: impl FnMut(
            &culprit_protocol::DiagnosticEvidenceRef,
        ) -> Result<
            Option<&'r crate::request_work::task_space::TaskSpaceObservation<RequestPoint<N, L>>>,
        >,
    ) -> Result<IncidentExplanation> {
        let mut tasks = Vec::new();
        for reference in &self.checked_task_contexts {
            if let Some(task) = task_at(reference)? {
                tasks.push((reference, task));
            }
        }
        self.retained_explanation(report, &tasks)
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
