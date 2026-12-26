//! A report is true to its read only if the read has every row that the report names.
use super::{CollectionDescription, DiagnosticEpisode, ReportRows, Result};
use crate::telemetry::{ActivityFrameEvidence, ActivityObservation, DiagnosticOriginalRow};
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::DiagnosticEvidenceRef;

impl DiagnosticEpisode {
    /// `poll` is the one that the read goes back to. The caller loads it if the read names one, and proves with it what the
    /// read was for. An error if the report names a row that isn't there, or isn't what the report says it is.
    pub fn verify_focused_rows(
        &self,
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
        poll: Option<&ActivityFrameEvidence<'_>>,
    ) -> Result<()> {
        let report = self.report.as_ref().ok_or_else(|| DeliveryProblem::Integrity.error())?;
        let primary = rows.iter().find(|row| row.reference == report.evidence()).ok_or_else(|| {
            culprit_model::locate_error!(
                DeliveryProblem::Integrity.error(),
                "delivery.diagnostic_recovery.participant.report_row_present"
            )
        })?;
        let population = self.report_rows(source, primary.record).ok_or_else(|| {
            culprit_model::locate_error!(
                DeliveryProblem::Integrity.error(),
                "delivery.diagnostic_recovery.participant.report_matches_observation"
            )
        })?;
        let valid = match population {
            ReportRows::Original => false,
            ReportRows::CurrentRequestWork => {
                source.focused_point(&primary.reference.capture_ref(), rows).is_ok_and(|point| point.is_some())
            }
            ReportRows::Blocking => self.matches_blocking_input(source, blocking_rows(rows)?.into_iter()),
            ReportRows::OwnAnswer => source.has_rows_of(report, rows, poll),
        };
        valid.then_some(()).ok_or_else(|| DeliveryProblem::Integrity.error())
    }
}

fn blocking_rows<'a>(
    rows: &[DiagnosticOriginalRow<'a>],
) -> Result<Vec<(&'a DiagnosticEvidenceRef, &'a ActivityObservation)>> {
    rows.iter()
        .map(|row| {
            Ok((row.reference, row.record.activity_observation().ok_or_else(|| DeliveryProblem::Integrity.error())?))
        })
        .collect()
}
