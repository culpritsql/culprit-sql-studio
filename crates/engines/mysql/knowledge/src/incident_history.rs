//! Presentation of native incident evidence.
use crate::metadata_locks::MysqlMetadataLockResource;
use culprit_model::{ActivityKey, format, t};

pub fn metadata_lock_context() -> String {
    t!("view.metadata_queue.candidate.recorded")
}

pub fn missing_metadata_lock_context() -> String {
    t!("view.metadata_queue.candidate.missing")
}

pub struct MetadataLockWords {
    pub victim_summary: String,
    pub mechanism: String,
    pub investigation: String,
    pub verify: String,
}

pub fn metadata_lock_candidate_summary(count: u32) -> String {
    t!("view.metadata_queue.candidate.summary", count = count)
}

pub fn metadata_lock_candidate_words(
    affected: &ActivityKey,
    resource: &MysqlMetadataLockResource,
    pending: u32,
    holders: u32,
) -> MetadataLockWords {
    MetadataLockWords {
        victim_summary: t!("view.metadata_queue.candidate.victim", session = &affected.session.id),
        mechanism: t!(
            "view.metadata_queue.candidate.mechanism",
            resource = format::escaped_preview(&format!("{}.{}", resource.schema, resource.name), 256).text,
            pending = pending,
            holders = holders
        ),
        investigation: t!("view.metadata_queue.candidate.action"),
        verify: t!("view.metadata_queue.candidate.verify"),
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
