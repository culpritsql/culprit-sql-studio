//! A report authenticates its complete row population before the caller resolves any earlier captures.
use super::{
    CollectionDescription, DiagnosticEpisode, DiagnosticReport, ReportActivityEvidence, ReportRows, Result,
    TelemetryRecord,
};
use crate::telemetry::DiagnosticOriginalRow;
use culprit_model::error_detail::DeliveryProblem;
use culprit_mssql::diagnostic_report::ReportObservation;
use culprit_protocol::DiagnosticEvidenceRef;

impl DiagnosticReport {
    /// Only expose the earlier evidence needed by this result after its complete row population has been checked.
    pub fn verify_focused_rows<'r>(
        &'r self,
        episode: &DiagnosticEpisode,
        source: &'r CollectionDescription,
        rows: &[DiagnosticOriginalRow<'r>],
    ) -> Result<Option<ReportActivityEvidence<'r>>> {
        let primary = rows.iter().find(|row| row.reference == self.evidence()).ok_or_else(|| {
            culprit_model::locate_error!(
                DeliveryProblem::Integrity.error(),
                "delivery.diagnostic_recovery.participant.report_row_present"
            )
        })?;
        let population =
            self.report_rows(episode, source, primary.record).filter(|_| self.is_valid()).ok_or_else(|| {
                culprit_model::locate_error!(
                    DeliveryProblem::Integrity.error(),
                    "delivery.diagnostic_recovery.participant.report_matches_observation"
                )
            })?;
        let valid = match population {
            ReportRows::Original => false,
            ReportRows::CurrentRequestWork | ReportRows::Native(ReportObservation::Page(_)) => {
                if rows.len() != 1
                    || !source.observation.covers_request()
                    || source.observation.snapshot().is_none_or(|snapshot| snapshot.records != 1)
                    || primary.reference.validate_canonical_record(source, primary.record).is_err()
                {
                    return Err(DeliveryProblem::Integrity.error());
                }
                if let ReportRows::Native(ReportObservation::Page(proof)) = population {
                    return Ok(Some(ReportActivityEvidence { source, proof }));
                }
                true
            }
            ReportRows::Blocking => {
                self.matches_blocking_input(episode, source, select(rows, TelemetryRecord::activity_observation)?)
            }
            ReportRows::Native(ReportObservation::RequestMemory) => self.matches_request_memory_input(
                source,
                select(rows, |record| record.operational()?.body.execution_grant())?,
            ),
            ReportRows::Native(ReportObservation::CompilationAdmission) => {
                self.matches_compiler_admission_input(source, select(rows, TelemetryRecord::operational)?)
            }
        };
        valid.then_some(None).ok_or_else(|| DeliveryProblem::Integrity.error())
    }
}

fn select<'a, T>(
    rows: &[DiagnosticOriginalRow<'a>],
    project: impl Fn(&'a TelemetryRecord) -> Option<&'a T>,
) -> Result<Vec<(&'a DiagnosticEvidenceRef, &'a T)>> {
    rows.iter()
        .map(|row| Ok((row.reference, project(row.record).ok_or_else(|| DeliveryProblem::Integrity.error())?)))
        .collect()
}
