//! A report authenticates its complete row population before the caller resolves any earlier captures.
use super::{CollectionDescription, DiagnosticEpisode, DiagnosticReport, Result, TelemetryRecord};
use crate::telemetry::DiagnosticOriginalRow;
use crate::telemetry::NativeDiagnosticReport;
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::DiagnosticEvidenceRef;

impl DiagnosticReport {
    /// Only return the primary observation after the entire result is accounted for.
    /// Any earlier Activity or page evidence still belongs to the storage owner.
    pub fn verify_focused_rows<'r>(
        &self,
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'r>],
    ) -> Result<&'r TelemetryRecord> {
        let primary = rows.iter().find(|row| row.reference == self.evidence()).ok_or_else(|| {
            culprit_model::locate_error!(
                DeliveryProblem::Integrity.error(),
                "delivery.diagnostic_recovery.participant.report_row_present"
            )
        })?;
        if !self.is_valid() || !self.matches_record(episode, source, primary.record) {
            return Err(culprit_model::locate_error!(
                DeliveryProblem::Integrity.error(),
                "delivery.diagnostic_recovery.participant.report_matches_observation"
            ));
        }
        let valid = match self {
            Self::OriginalObservation { .. } => false,
            Self::CurrentRequestWork { .. }
            | Self::Native(
                NativeDiagnosticReport::PageWait { .. }
                | NativeDiagnosticReport::PageWaitWriters { .. }
                | NativeDiagnosticReport::PageTaskHolders { .. },
            ) => {
                rows.len() == 1
                    && source.observation.covers_request()
                    && source.observation.snapshot().is_some_and(|snapshot| snapshot.records == 1)
                    && primary.reference.validate_canonical_record(source, primary.record).is_ok()
            }
            Self::Blocking { .. } => {
                self.matches_blocking_input(episode, source, select(rows, TelemetryRecord::activity_observation)?)
            }
            Self::Native(NativeDiagnosticReport::RequestMemory { .. }) => self.matches_request_memory_input(
                source,
                select(rows, |record| record.operational()?.body.execution_grant())?,
            ),
            Self::Native(NativeDiagnosticReport::CompilationAdmission { .. }) => {
                self.matches_compiler_admission_input(source, select(rows, TelemetryRecord::operational)?)
            }
        };
        valid.then_some(primary.record).ok_or_else(|| DeliveryProblem::Integrity.error())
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
