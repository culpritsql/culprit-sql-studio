//! Choose the most specific wording justified by the original waiter. The owner
//! interprets a lock only when a single direct edge connects that waiter and head.
use super::{FocusedClosure, output_retention};
use crate::blocking::{around_the_waiter, focused_chain, focused_root, lock_start};
use culprit_check_kit::{
    lock_advice::say_last_request_of_holder, presentation::metadata_queue, request_policy::RequestPolicy,
};
use culprit_model::{
    ActivityKey, Profile, Result,
    derived_diagnosis::{DerivedClaimKind, DerivedUnseen},
    i18n::{Message, MessageValue},
    message,
    reports::blocking_explanations::BlockingExplanation,
};
use culprit_protocol::{
    ActivityWaitOwner,
    activity::{
        ActivityIndex, ActivityLock, ActivityPoint, ActivitySession, LockWait, NativeSessionDetails, PreviousRequest,
        RequestPoint,
    },
    blocking::{BlockingChain, BlockingClassifier},
    derived_diagnosis::{explanation::IncidentExplanation, responsibility::StatementEvidence},
    reports::{
        blocking::{BlockingReport, MetadataQueueReport, OutputBlockingReport},
        maintenance_progress_report::MaintenanceProgressEntry,
    },
};

type Report<Lock, Command, Wait, Resource, Relation> = BlockingReport<
    Lock,
    MaintenanceProgressEntry<Command, Wait>,
    MetadataQueueReport<Resource>,
    OutputBlockingReport<Relation>,
>;

impl<S: NativeSessionDetails + Clone, L: ActivityLock + Clone, Source>
    FocusedClosure<'_, '_, RequestPoint<S, L>, Source>
{
    pub fn incident<Command, Wait, Resource, Relation>(
        self,
        report: Report<L, Command, Wait, Resource, Relation>,
        profile: &Profile,
        requests: Option<RequestPolicy>,
        native_guidance: impl FnOnce(&ActivityKey, &str, &LockWait<L>) -> Option<(Message, Message)>,
    ) -> Result<IncidentExplanation> {
        let waiter = &self.result.focus.original.key;
        let mut explanation = if let Some(words) = specialized(waiter, &report.output_retention, &report.metadata_queue)
        {
            IncidentExplanation::words(
                DerivedClaimKind::Observed,
                &words.mechanism,
                &words.investigation,
                &words.verify,
            )
            .with_victim(&words.victim_summary)
        } else {
            let mut answer = IncidentExplanation {
                action: Some(report.investigation.message()),
                verify: Some(report.verify.message()),
                ..IncidentExplanation::default()
            };
            // What the read didn't find out is no claim about the wait.
            if report.blocking.as_ref().is_some_and(|graph| !graph.chains.is_empty()) {
                answer.claim(DerivedClaimKind::Observed, report.summary.message());
            } else {
                answer.add_limitation(report.summary.message());
            }
            let chain = report.blocking.as_ref().and_then(|graph| {
                focused_chain(graph, &report.context, self.frame.native(), self.result, self.frame.read_complete())
            });
            // Nobody can end a session here, so what to do instead is said at once.
            if let Some(chain) = chain
                && matches!(chain.tree.owner, Some(ActivityWaitOwner::Transaction { .. }))
            {
                answer.claim(DerivedClaimKind::Observed, chain.headline.message());
                answer.append_action_message(chain.advice.message());
            }
            if let Some(root) = chain.and_then(|chain| focused_root(chain, waiter)) {
                if let Some(chain) = root.idle_transaction(self.frame.index()) {
                    explain_idle_transaction(chain, profile, &mut answer);
                    let index = self.frame.index();
                    add_last_request(index, root.head_row(index), profile, &mut answer);
                }
                if let Some((head, wait, lock)) = root.direct_lock()
                    && let Some((mechanism, action)) = native_guidance(head, wait, lock)
                {
                    answer.claim(DerivedClaimKind::Hypothesis, mechanism);
                    answer.append_action_message(action);
                }
            }
            answer
        };
        if let Some(progress) = report.maintenance_progress {
            explanation.append_words(
                DerivedClaimKind::Observed,
                &progress.explanation,
                &progress.investigation,
                &progress.verify,
            );
        }
        explanation.add_limits(report.limitations);
        explanation.add_limits(report.metadata_queue.limitations);
        explanation.add_limits(report.output_retention.limitations);
        add_doubts(&mut explanation);
        let queue = &report.metadata_queue.evidence;
        explanation.participants = around_the_waiter(self.frame, self.result, queue, profile)?;
        if let Some(locks) = requests.and_then(|own| own.locks)
            && explanation
                .participants
                .entries
                .iter()
                .filter_map(|one| one.unseen.as_ref())
                .any(DerivedUnseen::may_lack_a_right)
        {
            explanation.add_limitation((locks.all_sessions)());
        }
        Ok(explanation)
    }
}

/// The report alone never knows which statement took the lock. If the server says it later, the warnings go.
fn add_doubts(explanation: &mut IncidentExplanation) {
    let mut doubt = |text, then| explanation.doubt(text, StatementEvidence::StatementTransaction, then);
    doubt(unproven_action(), Some(message!("view.blocking.investigation.proven")));
    doubt(session_sql(), None);
    doubt(progress_cause(), None);
    doubt(metadata_queue::holder_sql(), Some(message!("view.metadata_queue.limit.mode")));
    doubt(output_retention::owner_sql(), None);
    doubt(output_retention::lock_unknown(), None);
    let sends =
        |dependency| message!("view.output_blocking.mechanism.proven", dependency = MessageValue::keyword(dependency));
    doubt(output_retention::granted_relation(), Some(sends("relation")));
    doubt(output_retention::native_session(), Some(sends("session")));
}

pub(super) fn unproven_action() -> Message {
    message!("view.blocking.investigation")
}

pub(super) fn session_sql() -> Message {
    message!("view.blocking.limit.session")
}

pub(super) fn progress_cause() -> Message {
    message!("view.maintenance_progress.limit.cause")
}

// An exact output-retention case precedes an overlapping metadata queue.
fn specialized<'a, Resource, Relation>(
    waiter: &ActivityKey,
    output: &'a OutputBlockingReport<Relation>,
    queue: &'a MetadataQueueReport<Resource>,
) -> Option<&'a BlockingExplanation> {
    if let Some(case) = output.evidence.cases.iter().find(|case| &case.waiter == waiter)
        && let Some(words) = output.explanations.iter().find(|words| words.key == case.key)
    {
        return Some(words);
    }
    let case = queue.evidence.affecting(waiter).next()?;
    queue.explanations.iter().find(|words| words.key == case.key)
}

/// What the head ran last, and whether that can have taken the lock. Two start times prove nothing, so it stays a guess.
fn add_last_request<S: ActivitySession, L: ActivityLock>(
    index: &ActivityIndex<'_, ActivityPoint<S, L>>,
    head: Option<&ActivityPoint<S, L>>,
    classifier: &impl BlockingClassifier,
    explanation: &mut IncidentExplanation,
) {
    let began = head.and_then(|head| lock_start(index.by_key().values().copied(), head, classifier));
    let previous = head.and_then(|head| head.previous.as_ref());
    say_last_request_of_holder(explanation, began, previous.and_then(PreviousRequest::module));
}

fn explain_idle_transaction<L>(chain: &BlockingChain<L>, profile: &Profile, explanation: &mut IncidentExplanation) {
    let head = MessageValue::name(&chain.head);
    let (has_age, duration) = match chain.transaction_ms.filter(|ms| ms.is_finite() && *ms >= 0.0) {
        Some(ms) => ("yes", MessageValue::Duration(ms)),
        None => ("no", MessageValue::Text(String::new())),
    };
    explanation.victim_summary = Some(message!(
        "view.blocking.synthesis.idle_transaction.victim",
        head = &head,
        has_age = MessageValue::keyword(has_age),
        duration = duration
    ));
    let mechanism = message!(
        "view.blocking.synthesis.idle_transaction.mechanism",
        head = &head,
        n = chain.waiters,
        count = MessageValue::Digits(chain.waiters.to_string())
    );
    explanation.claim(DerivedClaimKind::Observed, mechanism);
    explanation.append_action_message(Message::paragraph(vec![
        message!("view.blocking.synthesis.idle_transaction.action", head = head),
        profile.reporting.idle_in_transaction_prevention_advice.to_message(),
    ]));
}

#[cfg(test)]
mod tests;
