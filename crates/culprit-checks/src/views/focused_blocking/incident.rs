//! Choose the most specific wording justified by the original waiter. The owner
//! interprets a lock only when a single direct edge connects that waiter and head.
use super::FocusedClosure;
use crate::blocking::{focused_root, taking_part, with_blocking_roles};
use culprit_model::{
    ActivityKey, Profile, Result,
    i18n::{Message, MessageValue},
    message,
    reports::blocking_explanations::BlockingExplanation,
};
use culprit_protocol::{
    activity::{ActivityLock, LockWait, NativeSessionDetails, RequestPoint},
    blocking::BlockingChain,
    derived_diagnosis::{CachedStatementEvidence, DerivedIncidentQuery, explanation::IncidentExplanation},
    reports::{
        blocking::{BlockingReport, MetadataQueueReport, OutputBlockingReport},
        maintenance_progress_report::MaintenanceProgressEntry,
    },
};

type Report<Lock, Command, Wait, Resource, Candidate, Relation> = BlockingReport<
    Lock,
    MaintenanceProgressEntry<Command, Wait>,
    MetadataQueueReport<Resource, Candidate>,
    OutputBlockingReport<Relation>,
>;

impl<S: NativeSessionDetails + Clone + serde::Serialize, L: ActivityLock + Clone, Source>
    FocusedClosure<'_, '_, RequestPoint<S, L>, Source>
{
    pub fn incident<Cached: CachedStatementEvidence, Command, Wait, Resource, Candidate, Relation>(
        self,
        report: Report<L, Command, Wait, Resource, Candidate, Relation>,
        profile: &Profile,
        native_guidance: impl FnOnce(&ActivityKey, &str, &LockWait<L>) -> Option<(Message, Message)>,
    ) -> Result<IncidentExplanation<DerivedIncidentQuery<S, Cached>>> {
        let waiter = &self.result.focus.original.key;
        let mut explanation = if let Some(words) = specialized(waiter, &report.output_retention, &report.metadata_queue)
        {
            IncidentExplanation::with_victim(
                &words.victim_summary,
                &words.mechanism,
                &words.investigation,
                &words.verify,
            )
        } else {
            let mut answer = IncidentExplanation::words(&report.summary, &report.investigation, &report.verify);
            if let Some(root) = report.blocking.as_ref().and_then(|graph| {
                focused_root(graph, &report.context, self.frame.native(), self.result, self.frame.read_complete())
            }) {
                if let Some(chain) = root.idle_transaction(self.frame.index()) {
                    explain_idle_transaction(chain, profile, &mut answer);
                }
                if let Some((head, wait, lock)) = root.direct_lock()
                    && let Some((mechanism, action)) = native_guidance(head, wait, lock)
                {
                    answer.append_mechanism_message(mechanism);
                    answer.append_action_message(action);
                }
            }
            answer
        };
        if let Some(progress) = report.maintenance_progress {
            explanation.merge_followup(IncidentExplanation::words(
                &progress.explanation,
                &progress.investigation,
                &progress.verify,
            ));
        }
        explanation.add_limits(report.limitations);
        explanation.add_limits(report.metadata_queue.limitations);
        explanation.add_limits(report.output_retention.limitations);
        explanation.participants = taking_part(&self.frame.into(), waiter, None)?;
        let queue = &report.metadata_queue.evidence;
        with_blocking_roles(explanation, self.frame.into(), self.result, &report.relationships, queue)
    }
}

// An exact output-retention case precedes an overlapping metadata queue.
fn specialized<'a, Resource, Candidate, Relation>(
    waiter: &ActivityKey,
    output: &'a OutputBlockingReport<Relation>,
    queue: &'a MetadataQueueReport<Resource, Candidate>,
) -> Option<&'a BlockingExplanation> {
    if let Some(case) = output.evidence.cases.iter().find(|case| &case.waiter == waiter)
        && let Some(words) = output.explanations.iter().find(|words| words.key == case.key)
    {
        return Some(words);
    }
    let case = queue.evidence.affecting(waiter).next()?;
    queue.explanations.iter().find(|words| words.key == case.key)
}

fn explain_idle_transaction<L, Q>(
    chain: &BlockingChain<L>,
    profile: &Profile,
    explanation: &mut IncidentExplanation<Q>,
) {
    let (has_age, duration) = match chain.transaction_ms.filter(|ms| ms.is_finite() && *ms >= 0.0) {
        Some(ms) => ("yes", MessageValue::Duration(ms)),
        None => ("no", MessageValue::Text(String::new())),
    };
    explanation.victim_summary = Some(message!(
        "view.blocking.synthesis.idle_transaction.victim",
        head = chain.head.as_str(),
        has_age = MessageValue::keyword(has_age),
        duration = duration
    ));
    explanation.append_mechanism_message(message!(
        "view.blocking.synthesis.idle_transaction.mechanism",
        head = chain.head.as_str(),
        n = chain.waiters,
        count = MessageValue::Digits(chain.waiters.to_string())
    ));
    explanation.append_action_message(Message::paragraph(vec![
        message!("view.blocking.synthesis.idle_transaction.action", head = chain.head.as_str()),
        profile.reporting.idle_in_transaction_prevention_advice.to_message(),
    ]));
}

#[cfg(test)]
mod tests;
