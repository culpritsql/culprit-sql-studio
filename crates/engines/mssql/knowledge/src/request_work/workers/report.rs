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

use super::{WorkerBlockingOwner, WorkerContributionKind, WorkerHolder, WorkerStarvationEvidence};

/// Bounded Gold query detail; the entire native point remains retained and independently readable.
pub const MAX_PRESENTED_WORKER_ACTORS: usize =
    (culprit_protocol::derived_diagnosis::participants::MAX_PARTICIPANTS - 1) / 4;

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

pub(crate) fn render(
    context: NativeReadContext,
    worker_scope: SharedResourceIdentity,
    observed_at: String,
    source_state: SourceState,
    evidence: WorkerStarvationEvidence<ActivityWaitOwner>,
) -> WorkerStarvationReport {
    let mut mechanisms = Vec::from_iter(holder(&evidence));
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
                count = count
            ));
        }
    }
    if mechanisms.is_empty() {
        mechanisms.push(message!("view.worker_starvation.no_qualified_contributor"));
    }
    let mut lims = limitations(&evidence);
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

pub(crate) fn summary<Owner>(evidence: &WorkerStarvationEvidence<Owner>) -> Message {
    message!(
        "view.worker_starvation.summary",
        tasks = evidence.observed_tasks,
        workers = evidence.assigned_workers,
        waits = evidence.observed_threadpool_waits
    )
}

/// The one who has the workers, or that nobody stands out. `None` if the read shows nobody's workers.
pub(crate) fn holder<Owner: WorkerBlockingOwner>(evidence: &WorkerStarvationEvidence<Owner>) -> Option<Message> {
    Some(match evidence.holder()? {
        WorkerHolder::Blocker { owner, workers, total } => message!(
            "view.worker_starvation.holder.blocker",
            session = MessageValue::Digits(owner.session()?.id),
            workers = workers,
            total = total
        ),
        WorkerHolder::Request { request, workers, total } => message!(
            "view.worker_starvation.holder.request",
            session = MessageValue::Digits(request.session.id.clone()),
            workers = workers,
            total = total
        ),
        WorkerHolder::ManyRequests { requests } => {
            message!("view.worker_starvation.holder.many", requests = requests)
        }
    })
}

pub(crate) fn limitations<Owner>(evidence: &WorkerStarvationEvidence<Owner>) -> Vec<Message> {
    let mut reasons = vec![
        message!("view.worker_starvation.scope"),
        message!("view.worker_starvation.clocks"),
        message!("view.worker_starvation.units"),
        message!("view.worker_starvation.caller"),
    ];
    if evidence.tasks_limited || evidence.waits_limited {
        reasons.push(message!("view.worker_starvation.limited"));
    }
    if evidence.partly_visible {
        reasons.push(message!("view.worker_starvation.partly_visible"));
        reasons.push(crate::activity::reads::visibility::missing_right());
    }
    if evidence.unassigned_threadpool_waits > 0 {
        reasons.push(message!("view.worker_starvation.unassigned", count = evidence.unassigned_threadpool_waits));
    }
    if let Some(longest) = evidence.longest_unassigned_wait_ms {
        let longest = MessageValue::Duration(longest.get() as f64);
        reasons.push(message!("view.worker_starvation.unassigned_longest", longest = longest));
    }
    if evidence.impacted_schedulers.is_empty() {
        reasons.push(message!("view.worker_starvation.scheduler_unknown"));
    }
    let actors = evidence.contributions.iter().map(|row| &row.request).collect::<BTreeSet<_>>();
    if evidence.affected_requests.len() > MAX_PRESENTED_WORKER_ACTORS
        || actors.len() > MAX_PRESENTED_WORKER_ACTORS
        || evidence.blocking.len() > MAX_PRESENTED_WORKER_ACTORS
    {
        reasons.push(message!(
            "view.worker_starvation.presentation_limited",
            count = MessageValue::Digits(MAX_PRESENTED_WORKER_ACTORS.to_string())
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
    use super::{super::WorkerContribution, *};
    use crate::{
        activity::MssqlActivityPoint,
        test_support::{request_memory::context, workers::request},
    };
    use culprit_model::t;
    use culprit_protocol::SourcePartition;

    fn scope() -> SharedResourceIdentity {
        let SourcePartition::InstanceLocal { member: Some(member), .. } = context().partition else {
            unreachable!("the read names its server")
        };
        member
    }

    fn partial_actor_evidence() -> WorkerStarvationEvidence<ActivityWaitOwner> {
        WorkerStarvationEvidence::<ActivityWaitOwner> {
            observed_tasks: 0,
            assigned_workers: 0,
            observed_threadpool_waits: 1,
            unassigned_threadpool_waits: 1,
            longest_unassigned_wait_ms: None,
            affected_requests: vec![],
            impacted_schedulers: vec![],
            request_workers: vec![],
            contributions: vec![],
            blocking: vec![],
            tasks_limited: true,
            waits_limited: false,
            partly_visible: false,
            unqualified_requests: 1,
            unverified_worker_bindings: 0,
        }
    }

    fn assigned(session: usize, kind: WorkerContributionKind, scheduler: Option<u32>) -> WorkerContribution {
        let request = request::<MssqlActivityPoint>(&session.to_string()).key;
        WorkerContribution { request, kind, queue_scheduler_id: scheduler, assigned_workers: 2 }
    }

    #[test]
    fn only_workers_on_a_scheduler_with_a_queue_explain_it() {
        let explained = |contributions| {
            let mut evidence = partial_actor_evidence();
            evidence.contributions = contributions;
            let report = render(context(), scope(), "at".into(), SourceState::Collected, evidence);
            report.mechanisms.into_iter().map(ReportText::into_message).collect::<Vec<_>>()
        };
        let named = |kind: &'static str, count: u32| {
            message!("view.worker_starvation.mechanism", kind = MessageValue::keyword(kind), count = count)
        };
        let parallel = WorkerContributionKind::AssignedParallelWorkers;
        assert_eq!(
            explained(vec![
                assigned(42, parallel, Some(0)),
                assigned(43, parallel, Some(1)),
                assigned(44, parallel, None),
                assigned(42, WorkerContributionKind::LockWaitingAssignedWorkers, Some(0)),
            ]),
            [named("parallel", 4), named("blocked", 2)]
        );
        let nobody = message!("view.worker_starvation.no_qualified_contributor");
        assert_eq!(explained(vec![assigned(44, parallel, None)]), [nobody]);
    }

    #[test]
    fn a_partial_read_says_so() {
        let limits = |state| render(context(), scope(), "at".into(), state, partial_actor_evidence()).limitations;
        let partial = ReportText::from(message!("view.worker_starvation.partial"));
        assert!(limits(SourceState::Partial).contains(&partial));
        assert!(!limits(SourceState::Collected).contains(&partial));
    }

    #[test]
    fn a_part_of_the_workers_is_named_with_the_right_that_shows_them_all() {
        let mut evidence = partial_actor_evidence();
        let part = message!("view.worker_starvation.partly_visible");
        let right = crate::activity::reads::visibility::missing_right();
        assert!(!limitations(&evidence).contains(&part) && !limitations(&evidence).contains(&right));
        evidence.partly_visible = true;
        assert!(limitations(&evidence).contains(&part) && limitations(&evidence).contains(&right));
    }

    #[test]
    fn a_report_that_names_only_the_first_requests_says_so() {
        let cut = message!(
            "view.worker_starvation.presentation_limited",
            count = MessageValue::Digits(MAX_PRESENTED_WORKER_ACTORS.to_string())
        );
        let holders = |count: usize| {
            let mut evidence = partial_actor_evidence();
            evidence.contributions =
                (1..=count).map(|id| assigned(id, WorkerContributionKind::AssignedParallelWorkers, Some(0))).collect();
            evidence
        };
        let affected = |count: usize| {
            let mut evidence = partial_actor_evidence();
            evidence.affected_requests =
                (1..=count).map(|id| request::<MssqlActivityPoint>(&id.to_string()).key).collect();
            evidence
        };
        let both: [&dyn Fn(usize) -> WorkerStarvationEvidence<ActivityWaitOwner>; 2] = [&holders, &affected];
        for evidence in both {
            assert!(!limitations(&evidence(MAX_PRESENTED_WORKER_ACTORS)).contains(&cut));
            assert!(limitations(&evidence(MAX_PRESENTED_WORKER_ACTORS + 1)).contains(&cut));
        }
    }

    #[test]
    fn unknown_scheduler_unassigned_wait_and_partial_actor_context_are_independent_qualifications() {
        let evidence = partial_actor_evidence();
        assert!(evidence.is_valid());
        let reasons: Vec<_> = limitations(&evidence).iter().map(|message| message.render()).collect();
        for reason in [
            t!("view.worker_starvation.scope"),
            t!("view.worker_starvation.units"),
            t!("view.worker_starvation.clocks"),
            t!("view.worker_starvation.scheduler_unknown"),
            t!("view.worker_starvation.request_unverified"),
            t!("view.worker_starvation.limited"),
        ] {
            assert!(reasons.contains(&reason));
        }
    }

    #[test]
    fn qualifies_unknown_scheduler_unassigned_waits_and_partial_context() {
        let evidence = partial_actor_evidence();
        assert!(summary(&evidence).is_catalog_message());
        let reasons = limitations(&evidence);
        assert!(reasons.iter().all(Message::is_catalog_message));
        assert!(reasons.contains(&message!("view.worker_starvation.limited")));
        assert!(reasons.contains(&message!("view.worker_starvation.scheduler_unknown")));
        assert!(reasons.contains(&message!("view.worker_starvation.request_unverified")));
    }
}
