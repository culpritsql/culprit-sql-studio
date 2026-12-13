//! Shared wording of typed native queue evidence; no lock or SQL classification occurs in a consumer.
use crate::blocking::MetadataQueueResource;
use crate::{MetadataQueueReport, telemetry::ActivityFrameEvidence};
use culprit_model::blocking::{MetadataQueueIssue, MetadataQueueStatus};
use culprit_model::reports::blocking_explanations::MetadataQueueExplanation;
use culprit_model::{Result, format, t};
use culprit_model::{
    i18n::{MessageValue, ReportText},
    message,
};
use culprit_mysql_knowledge::incident_history::{
    MetadataLockWords, metadata_lock_candidate_summary, metadata_lock_candidate_words,
};
pub(super) fn explain(frame: &ActivityFrameEvidence<'_>) -> Result<MetadataQueueReport> {
    let evidence = crate::blocking::metadata_queue(frame)?;
    let summary = if !evidence.candidates.is_empty() {
        metadata_lock_candidate_summary(evidence.candidates.len() as u32)
    } else {
        match evidence.status {
            MetadataQueueStatus::Observed => {
                if evidence
                    .cascades
                    .first()
                    .is_some_and(|case| matches!(&case.resource, MetadataQueueResource::MssqlObject(_)))
                {
                    t!("view.metadata_queue.summary.object_observed", count = evidence.cascades.len() as u32)
                } else {
                    t!("view.metadata_queue.summary.observed", count = evidence.cascades.len() as u32)
                }
            }
            MetadataQueueStatus::NotEstablished => t!("view.metadata_queue.summary.not_established"),
            MetadataQueueStatus::Unavailable => t!("view.metadata_queue.summary.unavailable"),
        }
    };
    let mut explanations: Vec<MetadataQueueExplanation> = evidence
        .cascades
        .iter()
        .map(|case| {
            let resource = case
                .object_label
                .as_deref()
                .map(|label| MessageValue::Text(format::escaped_preview(label, 256).text))
                .unwrap_or_else(|| match &case.resource {
                    MetadataQueueResource::MssqlObject(tag) => MessageValue::from(message!(
                        "view.metadata_queue.resource.native_object",
                        database = &tag.database_id.to_string(),
                        object = &tag.associated_entity_id
                    )),
                    MetadataQueueResource::PostgresRelation(tag) => MessageValue::from(message!(
                        "view.metadata_queue.resource.native_relation",
                        database = &tag.database_oid,
                        relation = &tag.relation_oid
                    )),
                });
            MetadataQueueExplanation {
                key: case.key.clone(),
                victim_summary: ReportText::from(message!(
                    "view.metadata_queue.victim",
                    count = case.affected.len() as u32,
                    gate = &case.gatekeeper.session.id
                )),
                mechanism: match &case.resource {
                    MetadataQueueResource::MssqlObject(_) => ReportText::from(message!(
                        "view.metadata_queue.mechanism.object",
                        gate = &case.gatekeeper.session.id,
                        mode = &case.requested_mode,
                        resource = resource,
                        holders = case.holders.len() as u32
                    )),
                    MetadataQueueResource::PostgresRelation(_) => ReportText::from(message!(
                        "view.metadata_queue.mechanism",
                        gate = &case.gatekeeper.session.id,
                        mode = &case.requested_mode,
                        resource = resource,
                        holders = case.holders.len() as u32
                    )),
                },
                investigation: ReportText::from(message!("view.metadata_queue.investigation")),
                verify: match &case.resource {
                    MetadataQueueResource::MssqlObject(_) => {
                        ReportText::from(message!("view.metadata_queue.verify.object"))
                    }
                    MetadataQueueResource::PostgresRelation(_) => {
                        ReportText::from(message!("view.metadata_queue.verify"))
                    }
                },
            }
        })
        .collect();
    for candidate in &evidence.candidates {
        let MetadataLockWords { victim_summary, mechanism, investigation, verify } = metadata_lock_candidate_words(
            &candidate.affected,
            &candidate.resource,
            candidate.pending_exclusive.len() as u32,
            candidate.granted_holders.len() as u32,
        );
        explanations.push(MetadataQueueExplanation {
            key: candidate.key.clone(),
            victim_summary,
            mechanism,
            investigation,
            verify,
        });
    }
    let mut limitations = vec![
        ReportText::from(message!("view.metadata_queue.limit.scope")),
        ReportText::from(message!("view.metadata_queue.limit.sql")),
        ReportText::from(message!("view.metadata_queue.limit.point")),
    ];
    for issue in &evidence.issues {
        limitations.push(reason(*issue));
    }
    Ok(MetadataQueueReport { evidence, summary, explanations, limitations })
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
