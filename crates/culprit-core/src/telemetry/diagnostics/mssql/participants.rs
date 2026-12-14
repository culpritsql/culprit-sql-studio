//! The page report determines which authenticated activity frame and earlier page point are needed.
//! Storage supplies those originals. Local and recovered records go through the same proof.
use super::{ActivityFrameEvidence, CollectionDescription, DeliveryProblem, Result};
use crate::telemetry::{ActivityObservation, TelemetryRecord};
use culprit_mssql::diagnostic_report::PageEvidence;
use culprit_protocol::DiagnosticEvidenceRef;

pub struct ReportActivityEvidence<'a> {
    pub(in crate::telemetry::diagnostics) source: &'a CollectionDescription,
    pub(in crate::telemetry::diagnostics) proof: PageEvidence<'a, ActivityObservation>,
}

impl ReportActivityEvidence<'_> {
    pub fn activity(&self) -> &DiagnosticEvidenceRef {
        self.proof.activity()
    }

    pub fn related_page(&self) -> Option<&DiagnosticEvidenceRef> {
        self.proof.related_page()
    }

    pub fn verify(
        &self,
        frame: &ActivityFrameEvidence<'_>,
        related: Option<(&CollectionDescription, &TelemetryRecord)>,
    ) -> Result<()> {
        let matches = match (&self.proof, related) {
            (PageEvidence::Wait { page, participant, contexts }, None) => {
                let participation = crate::page_wait_blocking_participation(self.source, page, participant, frame)?;
                contexts.iter().eq(participation.references())
            }
            (PageEvidence::Writers { focus, contexts }, Some((source, row))) => {
                *contexts == source.writer_blocking_contexts(focus, row, frame)?
            }
            (PageEvidence::Holders(focus), Some((source, row))) => source.authenticates_task_holder(focus, row, frame),
            _ => false,
        };
        matches.then_some(()).ok_or_else(|| DeliveryProblem::Integrity.error())
    }
}
