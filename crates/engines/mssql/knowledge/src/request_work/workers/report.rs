//! Explain one authenticated native worker point. Assignment is narrower than harmful SQL or exclusive cause.
use culprit_model::i18n::ReportText;
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use std::collections::BTreeSet;

use culprit_model::{SharedResourceIdentity, SourceState};
use culprit_protocol::{NativeReadContext, activity::ActivityWaitOwner};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{WorkerContributionKind, WorkerStarvationEvidence};

/// The same source-free explanation is used by durable incident history and every Gold consumer.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
pub struct WorkerStarvationReport {
    pub context: NativeReadContext,
    pub worker_scope: SharedResourceIdentity,
    pub observed_at: String,
    pub source_state: SourceState,
    pub evidence: WorkerStarvationEvidence<ActivityWaitOwner>,
    pub summary: ReportText,
    pub mechanisms: Vec<ReportText>,
    pub investigation: ReportText,
    pub verify: ReportText,
    pub limitations: Vec<ReportText>,
}

pub fn render(
    context: NativeReadContext,
    worker_scope: SharedResourceIdentity,
    observed_at: String,
    source_state: SourceState,
    evidence: WorkerStarvationEvidence<ActivityWaitOwner>,
    max_presented_actors: usize,
) -> WorkerStarvationReport {
    let mut mechanisms = Vec::new();
    for kind in [
        WorkerContributionKind::AssignedParallelWorkers,
        WorkerContributionKind::PreemptiveAssignedWorkers,
        WorkerContributionKind::LockWaitingAssignedWorkers,
    ] {
        let count = evidence
            .contributions
            .iter()
            .filter(|row| row.kind == kind && row.queue_scheduler_id.is_some())
            .map(|row| row.assigned_workers)
            .sum::<u32>();
        if count > 0 {
            mechanisms.push(message!(
                "view.worker_starvation.mechanism",
                kind = MessageValue::keyword(match kind {
                    WorkerContributionKind::AssignedParallelWorkers => "parallel",
                    WorkerContributionKind::PreemptiveAssignedWorkers => "preemptive",
                    WorkerContributionKind::LockWaitingAssignedWorkers => "blocked",
                }),
                count = MessageValue::Digits(count.to_string())
            ));
        }
    }
    if mechanisms.is_empty() {
        mechanisms.push(message!("view.worker_starvation.no_qualified_contributor"));
    }
    let mut lims = limitations(&evidence, max_presented_actors);
    if source_state == SourceState::Partial {
        lims.push(message!("view.worker_starvation.partial"));
    }
    let summary_text = summary(&evidence);
    WorkerStarvationReport {
        context,
        worker_scope,
        observed_at,
        source_state,
        evidence,
        summary: summary_text.into(),
        mechanisms: mechanisms.into_iter().map(ReportText::from).collect(),
        investigation: message!("view.worker_starvation.action").into(),
        verify: message!("view.worker_starvation.verify").into(),
        limitations: lims.into_iter().map(ReportText::from).collect(),
    }
}

pub fn summary<Owner>(evidence: &WorkerStarvationEvidence<Owner>) -> Message {
    message!(
        "view.worker_starvation.summary",
        tasks = MessageValue::Digits(evidence.observed_tasks.to_string()),
        workers = MessageValue::Digits(evidence.assigned_workers.to_string()),
        waits = MessageValue::Digits(evidence.observed_threadpool_waits.to_string())
    )
}

pub fn limitations<Owner>(evidence: &WorkerStarvationEvidence<Owner>, max_presented_actors: usize) -> Vec<Message> {
    let mut reasons = vec![
        message!("view.worker_starvation.scope"),
        message!("view.worker_starvation.clocks"),
        message!("view.worker_starvation.units"),
        message!("view.worker_starvation.caller"),
    ];
    if evidence.tasks_limited || evidence.waits_limited {
        reasons.push(message!("view.worker_starvation.limited"));
    }
    if evidence.unassigned_threadpool_waits > 0 {
        reasons.push(message!(
            "view.worker_starvation.unassigned",
            count = MessageValue::Digits(evidence.unassigned_threadpool_waits.to_string())
        ));
    }
    if evidence.impacted_schedulers.is_empty() {
        reasons.push(message!("view.worker_starvation.scheduler_unknown"));
    }
    let actors = evidence.contributions.iter().map(|row| &row.request).collect::<BTreeSet<_>>();
    let owners = evidence.blocking.iter().map(|row| &row.owner).collect::<Vec<_>>();
    if evidence.affected_requests.len() > max_presented_actors
        || actors.len() > max_presented_actors
        || owners.len() > max_presented_actors
    {
        reasons.push(message!(
            "view.worker_starvation.presentation_limited",
            count = MessageValue::Digits(max_presented_actors.to_string())
        ));
    }
    if evidence.unverified_worker_bindings > 0 {
        reasons.push(message!("view.worker_starvation.worker_unverified"));
    }
    if evidence.unqualified_requests > 0 {
        reasons.push(message!("view.worker_starvation.request_unverified"));
    }
    reasons
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qualifies_unknown_scheduler_unassigned_waits_and_partial_context() {
        let evidence = WorkerStarvationEvidence::<ActivityWaitOwner> {
            observed_tasks: 0,
            assigned_workers: 0,
            observed_threadpool_waits: 1,
            unassigned_threadpool_waits: 1,
            affected_requests: vec![],
            impacted_schedulers: vec![],
            contributions: vec![],
            blocking: vec![],
            tasks_limited: true,
            waits_limited: false,
            unqualified_requests: 1,
            unverified_worker_bindings: 0,
        };
        let reasons = limitations(&evidence, 8);
        assert!(reasons.contains(&message!("view.worker_starvation.limited")));
        assert!(reasons.contains(&message!("view.worker_starvation.scheduler_unknown")));
        assert!(reasons.contains(&message!("view.worker_starvation.request_unverified")));
    }
}
