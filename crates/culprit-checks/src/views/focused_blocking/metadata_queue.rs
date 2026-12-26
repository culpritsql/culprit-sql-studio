//! Shared wording of typed native queue evidence; no lock or SQL classification occurs in a consumer.
use culprit_check_kit::lock_advice::{MetadataTicket, OwnLockResource, QueueSubject, QueueTarget};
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
fn target<Resource: OwnLockResource>(case: &MetadataQueueCascade<Resource>) -> Option<QueueTarget<'_>> {
    match case.resource.subject() {
        QueueSubject::Target(target) => Some(target),
        QueueSubject::Ticket(_) => None,
    }
}

fn ticket<Resource: OwnLockResource>(candidate: &Resource) -> Option<&dyn MetadataTicket> {
    match candidate.subject() {
        QueueSubject::Ticket(ticket) => Some(ticket),
        QueueSubject::Target(_) => None,
    }
}

fn explanation<Resource>(case: &MetadataQueueCascade<Resource>, target: &QueueTarget<'_>) -> BlockingExplanation {
    let resource = case
        .object_label
        .as_deref()
        .map(|label| MessageValue::Text(format::escaped_preview(label, 256).text))
        .unwrap_or_else(|| match target {
            QueueTarget::Object { database, object } => MessageValue::from(message!(
                "view.metadata_queue.resource.native_object",
                database = &database.to_string(),
                object = *object
            )),
            QueueTarget::Relation { database, relation } => MessageValue::from(message!(
                "view.metadata_queue.resource.native_relation",
                database = *database,
                relation = *relation
            )),
        });
    BlockingExplanation {
        key: case.key.clone(),
        victim_summary: ReportText::from(message!(
            "view.metadata_queue.victim",
            count = case.affected.len() as u32,
            gate = &case.gatekeeper.session.id
        )),
        mechanism: match target {
            QueueTarget::Object { .. } => ReportText::from(message!(
                "view.metadata_queue.mechanism.object",
                gate = &case.gatekeeper.session.id,
                mode = &case.requested_mode,
                resource = resource,
                holders = case.holders.len() as u32
            )),
            QueueTarget::Relation { .. } => ReportText::from(message!(
                "view.metadata_queue.mechanism",
                gate = &case.gatekeeper.session.id,
                mode = &case.requested_mode,
                resource = resource,
                holders = case.holders.len() as u32
            )),
        },
        investigation: ReportText::from(message!("view.metadata_queue.investigation")),
        verify: match target {
            QueueTarget::Object { .. } => ReportText::from(message!("view.metadata_queue.verify.object")),
            QueueTarget::Relation { .. } => ReportText::from(message!("view.metadata_queue.verify")),
        },
    }
}

pub fn report<Resource: OwnLockResource>(evidence: MetadataQueueEvidence<Resource>) -> MetadataQueueReport<Resource> {
    let summary = ReportText::worded(|| {
        if let Some(ticket) = evidence.candidates.iter().find_map(ticket) {
            return ticket.summary(evidence.candidates.len() as u32);
        }
        match evidence.status {
            MetadataQueueStatus::Observed => {
                if matches!(evidence.cascades.first().and_then(target), Some(QueueTarget::Object { .. })) {
                    t!("view.metadata_queue.summary.object_observed", count = evidence.cascades.len() as u32)
                } else {
                    t!("view.metadata_queue.summary.observed", count = evidence.cascades.len() as u32)
                }
            }
            MetadataQueueStatus::NotEstablished => t!("view.metadata_queue.summary.not_established"),
            MetadataQueueStatus::Unavailable => t!("view.metadata_queue.summary.unavailable"),
        }
    });
    let proven = evidence.cascades.iter().filter_map(|case| Some(explanation(case, &target(case)?)));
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

pub(super) fn holder_sql() -> Message {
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
