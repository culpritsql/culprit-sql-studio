//! Historical participation is bound to the original Activity receipt, not a later request with the same ID.

use super::PageWaitActivityEvidence;
use crate::telemetry::*;
use culprit_model::error::Result;
use culprit_mssql::request_work::page_waits::report::PageWaitBlockingParticipation;

pub fn page_wait_blocking_participation(
    source: &CollectionDescription,
    page: &PageWaitObservation,
    original: &ActivityRequestFocus,
    frame: &ActivityFrameEvidence<'_>,
) -> Result<PageWaitBlockingParticipation> {
    PageWaitActivityEvidence::Focused { source, original, frame }.admit(&[page])?;
    culprit_mssql::page_wait_blocking::participation(frame, &original.original.key, page.task_wait.is_some())
}

#[cfg(test)]
mod tests;
