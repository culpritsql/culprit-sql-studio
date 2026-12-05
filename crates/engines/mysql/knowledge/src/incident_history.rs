//! Presentation of native incident evidence.
pub fn metadata_lock_context() -> String {
    culprit_model::t!("view.metadata_queue.candidate.recorded")
}

pub fn missing_metadata_lock_context() -> String {
    culprit_model::t!("view.metadata_queue.candidate.missing")
}
