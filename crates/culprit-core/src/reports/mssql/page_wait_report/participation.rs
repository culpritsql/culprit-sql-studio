//! Historical participation is bound to the original Activity receipt, not a later request with the same ID.

use super::PageWaitActivityEvidence;
use crate::telemetry::*;
use culprit_model::error::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_mssql::request_work::page_waits::focus::PageActivityFrame;
use culprit_mssql::request_work::page_waits::report::PageWaitBlockingParticipation;
use culprit_protocol::DiagnosticEvidenceRef;

impl CollectionDescription {
    pub fn page_wait_blocking_contexts(
        &self,
        result: &ActivityWaitFocusResult,
        row: &TelemetryRecord,
        frame: &ActivityFrameEvidence<'_>,
    ) -> Result<Vec<DiagnosticEvidenceRef>> {
        let page = row
            .operational()
            .and_then(|row| row.body.page_wait())
            .ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        let participation = page_wait_blocking_participation(self, page, &result.focus.participant, frame)?;
        Ok(participation.references().cloned().collect())
    }
}

pub fn page_wait_blocking_participation(
    source: &CollectionDescription,
    page: &PageWaitObservation,
    original: &ActivityRequestFocus,
    frame: &ActivityFrameEvidence<'_>,
) -> Result<PageWaitBlockingParticipation> {
    PageWaitActivityEvidence::Focused { source, original, frame }.admit(&[page])?;
    frame.page_activity().participation(&original.original.key, page.task_wait.is_some())
}

#[cfg(test)]
mod tests;
