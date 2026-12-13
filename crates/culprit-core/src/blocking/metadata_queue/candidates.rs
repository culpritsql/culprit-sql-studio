//! Authenticate the host frame before passing its selected ticket point to the native owner.
use super::{
    ActivityFrameEvidence, MetadataLockContextDescription, MetadataLockContextReceipt, MetadataQueueCandidate,
    MetadataQueueEvidence, Result, invalid,
};
use culprit_model::blocking::{MetadataQueueIssue, MetadataQueueStatus};
use culprit_mysql_knowledge::metadata_locks::queue::{self, MetadataLockQueueEvidence};

pub(super) fn explain(
    frame: &ActivityFrameEvidence<'_>,
    header: &MetadataLockContextDescription,
) -> Result<MetadataQueueEvidence> {
    if !header.accepts_frame(frame) {
        return Err(invalid());
    }
    queue::explain(
        header.point(frame),
        header.request.request_end,
        frame.read_complete(),
        frame.is_qualified() && frame.context().has_qualified_local_owner(),
        |actor| frame.row(actor).is_some() && frame.has_session_generation_authority(&actor.session),
        || Ok(frame.source().captured_range()?.scope_id),
    )
}

impl MetadataLockQueueEvidence for MetadataQueueEvidence {
    fn from_tickets(
        status: MetadataQueueStatus,
        candidates: Vec<MetadataQueueCandidate>,
        issues: Vec<MetadataQueueIssue>,
    ) -> Self {
        Self { status, candidates, cascades: vec![], issues }
    }
    fn status(&self) -> MetadataQueueStatus {
        self.status
    }
    fn candidates(&self) -> &[MetadataQueueCandidate] {
        &self.candidates
    }
    fn issues(&self) -> &[MetadataQueueIssue] {
        &self.issues
    }
    fn has_cascades(&self) -> bool {
        !self.cascades.is_empty()
    }
}
