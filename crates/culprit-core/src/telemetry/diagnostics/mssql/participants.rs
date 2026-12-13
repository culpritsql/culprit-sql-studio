//! The page report determines which authenticated activity frame and earlier page point are needed.
//! Storage supplies those originals. Local and recovered records go through the same proof.
use super::{
    ActivityFrameEvidence, ActivityRequestFocus, CollectionDescription, DeliveryProblem, DiagnosticReport, Result,
};
use crate::telemetry::NativeDiagnosticReport;
use crate::telemetry::{PageTaskHolderFocus, PageWaitObservation, PageWaitWriterFocus, TelemetryRecord};
use culprit_protocol::DiagnosticEvidenceRef;

pub struct ReportActivityEvidence<'a> {
    pub activity: &'a DiagnosticEvidenceRef,
    pub related: Option<&'a DiagnosticEvidenceRef>,
    proof: PageProof<'a>,
}

enum PageProof<'a> {
    Wait {
        source: &'a CollectionDescription,
        page: &'a PageWaitObservation,
        participant: &'a ActivityRequestFocus,
        contexts: &'a [DiagnosticEvidenceRef],
    },
    Writers {
        focus: &'a PageWaitWriterFocus,
        contexts: &'a [DiagnosticEvidenceRef],
    },
    Holders(&'a PageTaskHolderFocus),
}

impl DiagnosticReport {
    pub fn required_activity_evidence<'a>(
        &'a self,
        source: &'a CollectionDescription,
        record: &'a TelemetryRecord,
    ) -> Result<Option<ReportActivityEvidence<'a>>> {
        let integrity = || DeliveryProblem::Integrity.error();
        let evidence = match self {
            Self::Native(NativeDiagnosticReport::PageWait { blocking_contexts, .. }) => {
                let focus = &source.focused_page_wait().ok_or_else(integrity)?.focus.participant;
                let page = record.operational().and_then(|row| row.body.page_wait()).ok_or_else(integrity)?;
                ReportActivityEvidence {
                    activity: &focus.parent,
                    related: None,
                    proof: PageProof::Wait { source, page, participant: focus, contexts: blocking_contexts },
                }
            }
            Self::Native(NativeDiagnosticReport::PageWaitWriters { blocking_contexts, .. }) => {
                let focus = source.page_wait_writer_focus().ok_or_else(integrity)?;
                ReportActivityEvidence {
                    activity: &focus.waiter.participant().parent,
                    related: Some(&focus.page),
                    proof: PageProof::Writers { focus, contexts: blocking_contexts },
                }
            }
            Self::Native(NativeDiagnosticReport::PageTaskHolders { .. }) => {
                let focus = source.page_task_holder_focus().ok_or_else(integrity)?;
                ReportActivityEvidence {
                    activity: &focus.participant.parent,
                    related: Some(&focus.page),
                    proof: PageProof::Holders(focus),
                }
            }
            Self::Blocking { .. }
            | Self::OriginalObservation { .. }
            | Self::Native(NativeDiagnosticReport::RequestMemory { .. })
            | Self::Native(NativeDiagnosticReport::CompilationAdmission { .. })
            | Self::CurrentRequestWork { .. } => return Ok(None),
        };
        Ok(Some(evidence))
    }
}

impl ReportActivityEvidence<'_> {
    pub fn verify(
        &self,
        frame: &ActivityFrameEvidence<'_>,
        related: Option<(&CollectionDescription, &TelemetryRecord)>,
    ) -> Result<()> {
        let matches = match (&self.proof, related) {
            (PageProof::Wait { source, page, participant, contexts }, None) => {
                let participation = crate::page_wait_blocking_participation(source, page, participant, frame)?;
                contexts.iter().eq(participation.references())
            }
            (PageProof::Writers { focus, contexts }, Some((source, row))) => {
                *contexts == source.writer_blocking_contexts(focus, row, frame)?
            }
            (PageProof::Holders(focus), Some((source, row))) => source.authenticates_task_holder(focus, row, frame),
            _ => false,
        };
        matches.then_some(()).ok_or_else(|| DeliveryProblem::Integrity.error())
    }
}
