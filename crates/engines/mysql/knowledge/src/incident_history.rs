//! Presentation of native incident evidence.
use crate::metadata_locks::queue::MetadataQueueCandidate;
use culprit_model::i18n::ReportText;
use culprit_model::reports::blocking_explanations::BlockingExplanation;
use culprit_model::{ActivityKey, format, t};
use culprit_model::{i18n::Message, message};

pub fn metadata_lock_context() -> Message {
    message!("view.metadata_queue.candidate.recorded")
}

pub fn missing_metadata_lock_context() -> Message {
    message!("view.metadata_queue.candidate.missing")
}

impl culprit_check_kit::lock_advice::MetadataTicket for MetadataQueueCandidate {
    fn summary(count: u32) -> String {
        t!("view.metadata_queue.candidate.summary", count = count)
    }

    fn explanation(&self) -> BlockingExplanation {
        BlockingExplanation {
            key: self.key.clone(),
            victim_summary: ReportText::from(message!(
                "view.metadata_queue.candidate.victim",
                session = &self.affected.session.id
            )),
            mechanism: ReportText::from(message!(
                "view.metadata_queue.candidate.mechanism",
                resource =
                    format::escaped_preview(&format!("{}.{}", self.resource.schema, self.resource.name), 256).text,
                pending = self.pending_exclusive.len() as u32,
                holders = self.granted_holders.len() as u32
            )),
            investigation: ReportText::from(message!("view.metadata_queue.candidate.action")),
            verify: ReportText::from(message!("view.metadata_queue.candidate.verify")),
        }
    }
}

pub enum MetadataLockRole {
    Affected,
    Candidate,
}

/// A pending ticket or a granted holder is contextual evidence, never an established culprit.
pub fn metadata_lock_role<'a>(
    actor: &ActivityKey,
    waiter: &ActivityKey,
    mut candidates: impl Iterator<Item = &'a ActivityKey>,
) -> Option<MetadataLockRole> {
    if actor == waiter {
        Some(MetadataLockRole::Affected)
    } else {
        candidates.any(|candidate| actor == candidate).then_some(MetadataLockRole::Candidate)
    }
}
