//! SQL Server history and retained task-space context, derived from the same qualified answer.
use super::{TemporaryResourceAnswer, TemporaryResourceContribution, TemporaryResourceMechanism};
use crate::request_work::task_space::report::{TaskAllocationActivity, TaskSpaceReport};
use culprit_model::{SourceState, format, t};

const MAX_RETAINED_TASK_EXPLANATIONS: usize = 8;

pub struct TemporaryResourceExplanation {
    pub mechanism: Option<String>,
    pub action: Option<String>,
}

impl TemporaryResourceAnswer {
    pub fn incident_history_words(&self) -> Vec<String> {
        let mut reasons = vec![
            t!("view.tempdb_question.summary"),
            t!(
                "view.tempdb_question.clocks",
                original_from = &self.basis_context.observed_from,
                original_until = &self.basis_context.observed_until,
                result_from = &self.result_context.observed_from,
                result_until = &self.result_context.observed_until
            ),
            t!(
                "view.tempdb_question.coverage",
                state = match self.source_state {
                    SourceState::Collected => "collected",
                    SourceState::Empty => "empty",
                    SourceState::Partial => "partial",
                    SourceState::Unavailable => "unavailable",
                    SourceState::NotApplicable => "unsupported",
                }
            ),
            t!("view.tempdb_question.counters"),
            t!("view.tempdb_question.role"),
            t!(
                "view.tempdb_question.checked",
                n = self.checked_task_context_count,
                count = format::digits(self.checked_task_context_count.to_string())
            ),
            t!(
                "view.tempdb_question.receipts",
                n = self.observed_tasks,
                count = format::digits(self.observed_tasks.to_string())
            ),
        ];
        reasons.extend(self.contributions.iter().map(contribution));
        reasons
    }

    pub fn retained_explanation(&self, report: &TaskSpaceReport) -> TemporaryResourceExplanation {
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
            if !mechanisms.contains(&entry.explanation) {
                mechanisms.push(entry.explanation.clone());
            }
            if !actions.contains(&entry.investigation) {
                actions.push(entry.investigation.clone());
            }
        }
        if mechanisms.is_empty() && report.entries.is_empty() && self.source_state != SourceState::Collected {
            mechanisms.push(report.summary.clone());
        }
        TemporaryResourceExplanation {
            mechanism: (!mechanisms.is_empty()).then(|| mechanisms.join("\n\n")),
            action: (!actions.is_empty()).then(|| actions.join("\n\n")),
        }
    }
}

fn contribution(value: &TemporaryResourceContribution) -> String {
    let state = match value {
        TemporaryResourceContribution::Observed { .. } => "observed",
        TemporaryResourceContribution::Unresolved { .. } => "unresolved",
    };
    match value.mechanism() {
        TemporaryResourceMechanism::UserAllocations => t!("view.tempdb_question.user", state = state),
        TemporaryResourceMechanism::InternalAllocations => t!("view.tempdb_question.internal", state = state),
        TemporaryResourceMechanism::CleanupBoundary => t!("view.tempdb_question.boundary", state = state),
        TemporaryResourceMechanism::VersionProtection => t!("view.tempdb_question.protection", state = state),
        TemporaryResourceMechanism::VersionGeneration => t!("view.tempdb_question.generation"),
        TemporaryResourceMechanism::SpillOrEstimate => t!("view.tempdb_question.spill"),
        TemporaryResourceMechanism::ConcurrentReservations => t!("view.tempdb_question.reservations"),
        TemporaryResourceMechanism::DataCapacity => t!("view.tempdb_question.data_capacity"),
        TemporaryResourceMechanism::LogCapacity => t!("view.tempdb_question.log_capacity"),
        TemporaryResourceMechanism::AllocationLatch => t!("view.tempdb_question.latch"),
        TemporaryResourceMechanism::PhysicalIo => t!("view.tempdb_question.io"),
    }
}
