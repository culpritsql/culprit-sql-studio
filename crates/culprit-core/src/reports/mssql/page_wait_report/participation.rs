//! Historical participation is bound to the original Activity receipt, not a later request with the same ID.

use super::PageWaitActivityEvidence;
use crate::telemetry::*;
use culprit_model::error::Result;
use culprit_model::locate_error;
use culprit_model::{
    error_detail::{CollectionStop, DeliveryProblem},
    time::ObservationBounds,
};
use culprit_mssql::page_wait_blocking::OriginalFrame;
use culprit_mssql::request_work::page_waits::report::PageWaitBlockingParticipation;
use culprit_protocol::{DiagnosticEvidenceRef, TelemetryStream};

impl ActivityFrameEvidence<'_> {
    pub(crate) fn page_activity(&self) -> OriginalFrame<'_, ActivityObservation> {
        OriginalFrame {
            source: &self.source().source,
            native: self.native(),
            context: self.context(),
            index: self.index(),
            references: self.references(),
            read_complete: self.read_complete(),
        }
    }
}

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
    validate_source_binding(source, page, original, frame)?;
    frame.page_activity().participation(&original.original.key, page.task_wait.is_some())
}

fn validate_source_binding(
    source: &CollectionDescription,
    page: &PageWaitObservation,
    original: &ActivityRequestFocus,
    frame: &ActivityFrameEvidence<'_>,
) -> Result<()> {
    PageWaitActivityEvidence::Focused { source, original, frame }.validate()?;
    if !source
        .observation
        .snapshot()
        .is_some_and(|snapshot| snapshot.accepts(TelemetryStream::OperationalSamples, &page.source))
        || !crate::telemetry::page_wait_fits_source(page, source)
        || ObservationBounds::new(&original.original_observed_at, &page.observed_from).is_none()
        || matches!(
            &source.observation,
            SourceObservation::Snapshot {
                header: None,
                scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedPageWaitScope { result, .. })),
                ..
            } if !result.accepts_observation(page)
        )
        || page.request.key != original.original.key
        || page.request.statement_identity.as_ref() != Some(&original.statement_identity)
        || page.task_wait.is_none()
            && !original.original.wait.as_ref().is_some_and(|wait| {
                wait.identified_resources.contains(&page.resource)
                    && wait.native_type.as_deref()
                        == page.request.wait.as_ref().and_then(|wait| wait.native_type.as_deref())
            })
    {
        return Err(CollectionStop::InvalidPage.error());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
