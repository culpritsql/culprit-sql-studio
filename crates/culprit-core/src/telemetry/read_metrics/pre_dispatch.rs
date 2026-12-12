//! Positive original acquisition proof only; neither admission charges nor unavailable costs imply dispatch.
use super::ReadWorkMetrics;
use culprit_protocol::SourceWorkState;

impl ReadWorkMetrics {
    /// A complete original roster proves that every fresh acquisition failed before an authenticated
    /// reader was available. The actual source owner must independently confirm quiescence. This proof
    /// neither changes charged source queries nor authorizes deleting any retained native evidence.
    pub fn proves_pre_dispatch_connection_failure(&self, settlement: SourceWorkState) -> bool {
        settlement == SourceWorkState::Quiescent
            && self.is_valid()
            && self.active_tasks == 0
            && self.untracked_tasks == 0
            && self.templates.is_empty()
            && self.connection_work.as_ref().is_some_and(|work| work.proves_failed_acquisitions())
            && self.native_session_work.as_ref().is_none_or(|work| work.is_unobserved_after_failed_acquisition())
    }
}

#[cfg(test)]
mod tests;
