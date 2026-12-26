//! Shared wording of typed native queue evidence; no lock or SQL classification occurs in a consumer.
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

fn explanation<Resource>(case: &MetadataQueueCascade<Resource>, resource: MessageValue) -> BlockingExplanation {
    BlockingExplanation {
        key: case.key.clone(),
        victim_summary: ReportText::from(message!(
            "view.metadata_queue.victim",
            count = case.affected.len() as u32,
            gate = &case.gatekeeper.session.id
        )),
        mechanism: ReportText::from(message!(
            "view.metadata_queue.mechanism",
            gate = &case.gatekeeper.session.id,
            mode = &case.requested_mode,
            resource = resource,
            holders = case.holders.len() as u32
        )),
        investigation: ReportText::from(message!("view.metadata_queue.investigation")),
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
        assert!(mechanism(None).starts_with("Session 52 requests exclusive on table no. 7."));
        assert!(mechanism(Some("shop.orders")).starts_with("Session 52 requests exclusive on shop.orders."));
    }

    #[test]
    fn tickets_are_a_guess_of_their_engine_and_never_prove_a_queue() {
        let told = told(vec![cascade(Locked::Tickets, Some("shop.orders"))], vec![Locked::Tickets]);
        assert_eq!(told.summary.as_str(), "1 guessed");
        assert_eq!(told.explanations.iter().map(|words| words.key.as_str()).collect::<Vec<_>>(), ["guess"]);
    }
}
