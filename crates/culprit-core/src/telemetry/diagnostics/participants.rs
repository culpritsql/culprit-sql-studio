//! A report authenticates its complete row population before the caller resolves any earlier captures.
use super::{CollectionDescription, DiagnosticEpisode, ReportActivityEvidence, ReportRows, Result};
use crate::telemetry::{ActivityObservation, DiagnosticOriginalRow};
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::DiagnosticEvidenceRef;

impl DiagnosticEpisode {
    /// Only expose the earlier evidence needed by this result after its complete row population has been checked.
    pub fn verify_focused_rows<'r>(
        &'r self,
        source: &'r CollectionDescription,
        rows: &[DiagnosticOriginalRow<'r>],
    ) -> Result<Option<ReportActivityEvidence<'r>>> {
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
            ReportRows::CurrentRequestWork | ReportRows::Page(_) => {
                if !source.focused_point(&primary.reference.capture_ref(), rows).is_ok_and(|point| point.is_some()) {
                    return Err(DeliveryProblem::Integrity.error());
                }
                if let ReportRows::Page(proof) = population {
                    return Ok(Some(proof));
                }
                true
            }
            ReportRows::Blocking => self.matches_blocking_input(source, blocking_rows(rows)?.into_iter()),
            ReportRows::RequestMemory => source.matches_request_memory_input(report, rows),
            ReportRows::CompilationAdmission => source.matches_compiler_admission_input(report, rows),
        };
        valid.then_some(None).ok_or_else(|| DeliveryProblem::Integrity.error())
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
