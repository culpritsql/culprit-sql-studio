//! Shared wording of typed native queue evidence; no lock or SQL classification occurs in a consumer.
use culprit_check_kit::lock_advice::MetadataTicket;
use culprit_model::blocking::{MetadataQueueIssue, MetadataQueueStatus};
use culprit_model::reports::blocking_explanations::BlockingExplanation;
use culprit_model::{format, t};
use culprit_model::{
    i18n::{Message, MessageValue, ReportText},
    message,
};
use culprit_protocol::{blocking::queue::MetadataQueueEvidence, reports::blocking::MetadataQueueReport};

/// The distinction affects the displayed reference and the verification instructions only.
pub enum QueueTarget<'a> {
    Object { database: u32, object: &'a str },
    Relation { database: &'a str, relation: &'a str },
}

pub trait QueueResource {
    fn target(&self) -> QueueTarget<'_>;
}

pub fn report<Resource: QueueResource, Candidate: MetadataTicket>(
    evidence: MetadataQueueEvidence<Resource, Candidate>,
) -> MetadataQueueReport<Resource, Candidate> {
    let summary = ReportText::worded(|| {
        if !evidence.candidates.is_empty() {
            Candidate::summary(evidence.candidates.len() as u32)
        } else {
            match evidence.status {
                MetadataQueueStatus::Observed => {
                    if evidence
                        .cascades
                        .first()
                        .is_some_and(|case| matches!(case.resource.target(), QueueTarget::Object { .. }))
                    {
                        t!("view.metadata_queue.summary.object_observed", count = evidence.cascades.len() as u32)
                    } else {
                        t!("view.metadata_queue.summary.observed", count = evidence.cascades.len() as u32)
                    }
                }
                MetadataQueueStatus::NotEstablished => t!("view.metadata_queue.summary.not_established"),
                MetadataQueueStatus::Unavailable => t!("view.metadata_queue.summary.unavailable"),
            }
        }
    });
    let mut explanations: Vec<BlockingExplanation> = evidence
        .cascades
        .iter()
        .map(|case| {
            let resource = case
                .object_label
                .as_deref()
                .map(|label| MessageValue::Text(format::escaped_preview(label, 256).text))
                .unwrap_or_else(|| match case.resource.target() {
                    QueueTarget::Object { database, object } => MessageValue::from(message!(
                        "view.metadata_queue.resource.native_object",
                        database = &database.to_string(),
                        object = object
                    )),
                    QueueTarget::Relation { database, relation } => MessageValue::from(message!(
                        "view.metadata_queue.resource.native_relation",
                        database = database,
                        relation = relation
                    )),
                });
            BlockingExplanation {
                key: case.key.clone(),
                victim_summary: ReportText::from(message!(
                    "view.metadata_queue.victim",
                    count = case.affected.len() as u32,
                    gate = &case.gatekeeper.session.id
                )),
                mechanism: match case.resource.target() {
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
                verify: match case.resource.target() {
                    QueueTarget::Object { .. } => ReportText::from(message!("view.metadata_queue.verify.object")),
                    QueueTarget::Relation { .. } => ReportText::from(message!("view.metadata_queue.verify")),
                },
            }
        })
        .collect();
    explanations.extend(evidence.candidates.iter().map(MetadataTicket::explanation));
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
