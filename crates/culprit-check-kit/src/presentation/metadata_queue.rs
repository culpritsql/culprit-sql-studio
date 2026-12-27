//! Shared wording of typed native queue evidence; no lock or SQL classification occurs in a consumer.
use super::few::first_of;
use crate::lock_advice::{MetadataTicket, OwnLockResource, QueueSubject};
use culprit_model::blocking::{MetadataQueueIssue, MetadataQueueStatus};
use culprit_model::reports::blocking_explanations::BlockingExplanation;
use culprit_model::{format, t};
use culprit_model::{
    i18n::{Message, MessageValue, ReportText},
    message,
};
use culprit_protocol::{
    blocking::queue::{MetadataQueueCascade, MetadataQueueEvidence},
    reports::blocking::MetadataQueueReport,
};
use std::collections::BTreeSet;

/// What the requests of a proven queue wait for. A lock that only has tickets never proves one.
fn named<Resource: OwnLockResource>(case: &MetadataQueueCascade<Resource>) -> Option<MessageValue> {
    match case.resource.subject() {
        QueueSubject::Proven(name) => Some(match &case.object_label {
            Some(label) => MessageValue::Text(format::escaped_preview(label, 256).text),
            None => name.into(),
        }),
        QueueSubject::Ticket(_) => None,
    }
}

fn ticket<Resource: OwnLockResource>(candidate: &Resource) -> Option<&dyn MetadataTicket> {
    match candidate.subject() {
        QueueSubject::Ticket(ticket) => Some(ticket),
        QueueSubject::Proven(_) => None,
    }
}

/// Whoever has the lock comes first: the request in line only made the others wait because it had to wait itself.
fn explanation<Resource>(case: &MetadataQueueCascade<Resource>, resource: MessageValue) -> BlockingExplanation {
    let gate = &case.gatekeeper.session.id;
    let holders: BTreeSet<_> = case.holders.iter().map(|holder| &holder.actor.session.id).collect();
    let n = holders.len();
    let holders = holders.into_iter().map(|id| message!("view.case.who.session", id = MessageValue::name(id)));
    let who = first_of(holders.collect(), n, false);
    BlockingExplanation {
        key: case.key.clone(),
        victim_summary: ReportText::from(message!(
            "view.metadata_queue.victim",
            count = case.affected.len() as u32,
            gate = gate
        )),
        mechanism: ReportText::from(message!(
            "view.metadata_queue.mechanism",
            who = who.clone(),
            n = n,
            gate = gate,
            mode = &case.requested_mode,
            resource = resource
        )),
        investigation: ReportText::from(message!("view.metadata_queue.investigation", who = who, n = n, gate = gate)),
        verify: ReportText::from(message!("view.metadata_queue.verify")),
    }
}

pub fn report<Resource: OwnLockResource>(evidence: MetadataQueueEvidence<Resource>) -> MetadataQueueReport<Resource> {
    let summary = ReportText::worded(|| {
        if let Some(ticket) = evidence.candidates.iter().find_map(ticket) {
            return ticket.summary(evidence.candidates.len() as u32);
        }
        match evidence.status {
            MetadataQueueStatus::Observed => {
                t!("view.metadata_queue.summary.observed", count = evidence.cascades.len() as u32)
            }
            MetadataQueueStatus::NotEstablished => t!("view.metadata_queue.summary.not_established"),
            MetadataQueueStatus::Unavailable => t!("view.metadata_queue.summary.unavailable"),
        }
    });
    let proven = evidence.cascades.iter().filter_map(|case| Some(explanation(case, named(case)?)));
    let guessed = evidence.candidates.iter().filter_map(ticket).map(MetadataTicket::explanation);
    let explanations: Vec<BlockingExplanation> = proven.chain(guessed).collect();
    let mut limitations = vec![
        ReportText::from(message!("view.metadata_queue.limit.scope")),
        ReportText::from(holder_sql()),
        ReportText::from(message!("view.metadata_queue.limit.point")),
    ];
    for issue in &evidence.issues {
        limitations.push(reason(*issue));
    }
    MetadataQueueReport { evidence, summary, explanations, limitations }
}

pub fn holder_sql() -> Message {
    message!("view.metadata_queue.limit.sql")
}

fn reason(issue: MetadataQueueIssue) -> ReportText {
    match issue {
        MetadataQueueIssue::UnqualifiedOriginal => ReportText::from(message!("view.metadata_queue.issue.original")),
        MetadataQueueIssue::IncompleteRead => ReportText::from(message!("view.metadata_queue.issue.incomplete")),
        MetadataQueueIssue::NativeDetailsNotRecorded => {
            ReportText::from(message!("view.metadata_queue.issue.not_recorded"))
        }
        MetadataQueueIssue::NativeVisibilityUnavailable => {
            ReportText::from(message!("view.metadata_queue.issue.visibility"))
        }
        MetadataQueueIssue::UnqualifiedParticipant => {
            ReportText::from(message!("view.metadata_queue.issue.participant"))
        }
        MetadataQueueIssue::PointChanged => ReportText::from(message!("view.metadata_queue.issue.changed")),
        MetadataQueueIssue::LockEvidenceLimited => ReportText::from(message!("view.metadata_queue.issue.limited")),
        MetadataQueueIssue::TooManyLocks => ReportText::from(message!("view.metadata_queue.issue.too_many_locks")),
        MetadataQueueIssue::UnsupportedResource => ReportText::from(message!("view.metadata_queue.issue.resource")),
        MetadataQueueIssue::UnknownModeOrEdge => ReportText::from(message!("view.metadata_queue.issue.unknown_edge")),
        MetadataQueueIssue::MixedGrantedAndPending => ReportText::from(message!("view.metadata_queue.issue.mixed")),
        MetadataQueueIssue::PendingBlockerNotExposed => {
            ReportText::from(message!("view.metadata_queue.issue.pending_native"))
        }
        MetadataQueueIssue::NativeLifetimeNotRecorded => {
            ReportText::from(message!("view.metadata_queue.issue.native_lifetime"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{
        ActivityKey, NativeActivityIdentity,
        blocking::{MetadataQueueAffected, MetadataQueueHolder},
        disclosure::SqlDisclosure,
    };

    /// What an engine locks: a thing that it names, or one of which it only has tickets.
    enum Locked {
        Named(&'static str),
        Tickets,
    }

    impl MetadataTicket for Locked {
        fn summary(&self, count: u32) -> String {
            format!("{count} guessed")
        }

        fn explanation(&self) -> BlockingExplanation {
            BlockingExplanation {
                key: "guess".into(),
                victim_summary: ReportText::display_only(""),
                mechanism: ReportText::display_only(""),
                investigation: ReportText::display_only(""),
                verify: ReportText::display_only(""),
            }
        }
    }

    impl OwnLockResource for Locked {
        fn subject(&self) -> QueueSubject<'_> {
            match self {
                Self::Named(name) => QueueSubject::Proven(Message::from(*name)),
                Self::Tickets => QueueSubject::Ticket(self),
            }
        }

        fn redacted(&self, _: SqlDisclosure) -> serde_json::Value {
            serde_json::Value::Null
        }
    }

    fn session(id: &str) -> ActivityKey {
        let session = NativeActivityIdentity { id: id.into(), generation: "2026-10-11T11:00:00Z".into() };
        ActivityKey { session, request: None, transaction: None }
    }

    fn cascade(resource: Locked, object_label: Option<&str>) -> MetadataQueueCascade<Locked> {
        MetadataQueueCascade {
            key: "queue".into(),
            observed_at: "2026-10-11T12:00:00Z".into(),
            resource,
            object_label: object_label.map(Into::into),
            gatekeeper: session("52"),
            requested_mode: "exclusive".into(),
            holders: vec![MetadataQueueHolder { actor: session("51"), granted_modes: vec!["shared".into()] }],
            affected: vec![MetadataQueueAffected { actor: session("53"), requested_mode: "shared".into() }],
        }
    }

    fn told(cascades: Vec<MetadataQueueCascade<Locked>>, candidates: Vec<Locked>) -> MetadataQueueReport<Locked> {
        let status = MetadataQueueStatus::Observed;
        report(MetadataQueueEvidence { status, candidates, cascades, issues: Vec::new() })
    }

    #[test]
    fn a_proven_queue_names_what_is_locked_by_its_label_or_else_as_its_engine_does() {
        let mechanism = |label| {
            let told = told(vec![cascade(Locked::Named("table no. 7"), label)], vec![]);
            assert_eq!(told.summary.as_str(), "This observation establishes one queue in front of a lock.");
            told.explanations[0].mechanism.as_str().to_owned()
        };
        assert!(mechanism(None).starts_with("Session 51 has a lock on table no. 7."));
        assert!(mechanism(Some("shop.orders")).starts_with("Session 51 has a lock on shop.orders."));
    }

    #[test]
    fn whoever_has_the_lock_comes_first_and_the_advice_is_for_both() {
        let mut queue = cascade(Locked::Named("shop.orders"), None);
        let words = |queue| {
            let told = told(vec![queue], vec![]).explanations.remove(0);
            [told.mechanism, told.investigation].map(|text| text.as_str().to_owned())
        };
        let holder = |id| MetadataQueueHolder { actor: session(id), granted_modes: vec!["shared".into()] };
        let [mechanism, action] = words(cascade(Locked::Named("shop.orders"), None));
        assert_eq!(
            mechanism,
            "Session 51 has a lock on shop.orders. Session 52 asks for exclusive there and waits for it, and the others \
             stand in line behind that request."
        );
        assert_eq!(
            action,
            "Two things help. Session 51 can end its transaction: then session 52 gets its lock, and the others follow. \
             Or cancel the request of session 52: then the others go on at once, and it can run again when nobody has the \
             lock. Check first that they still stand there."
        );

        // One session can have the lock in several ways.
        queue.holders.extend([holder("51"), holder("41"), holder("42"), holder("43")]);
        let [mechanism, action] = words(queue);
        assert!(mechanism.starts_with("Session 41, Session 42, Session 43, and 1 more have a lock on"), "{mechanism}");
        assert!(action.contains(" 1 more can end their transactions: "), "{action}");
    }

    #[test]
    fn tickets_are_a_guess_of_their_engine_and_never_prove_a_queue() {
        let told = told(vec![cascade(Locked::Tickets, Some("shop.orders"))], vec![Locked::Tickets]);
        assert_eq!(told.summary.as_str(), "1 guessed");
        assert_eq!(told.explanations.iter().map(|words| words.key.as_str()).collect::<Vec<_>>(), ["guess"]);
    }
}
