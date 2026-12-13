//! A report authenticates its complete row population before the caller resolves any earlier captures.
use super::{CollectionDescription, DiagnosticEpisode, DiagnosticReport, Result, TelemetryRecord};
use crate::telemetry::DiagnosticOriginalRow;
use crate::telemetry::NativeDiagnosticReport;
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::DiagnosticEvidenceRef;

impl DiagnosticReport {
    pub fn verify_focused_rows(
        &self,
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> Result<()> {
        let valid = match self {
            Self::OriginalObservation { .. } => false,
            Self::Native(NativeDiagnosticReport::PageWait { .. }) => true, // Its selected point and original Activity frame supply the proof.
            Self::Blocking { .. } => {
                self.matches_blocking_input(episode, source, select(rows, TelemetryRecord::activity_observation)?)
            }
            Self::Native(NativeDiagnosticReport::RequestMemory { .. }) => self.matches_request_memory_input(
                source,
                select(rows, |record| record.operational()?.body.execution_grant())?,
            ),
            Self::CurrentRequestWork { .. } => {
                self.matches_current_request_work_input(source, select(rows, TelemetryRecord::operational)?)
            }
            Self::Native(NativeDiagnosticReport::CompilationAdmission { .. }) => {
                self.matches_compiler_admission_input(source, select(rows, TelemetryRecord::operational)?)
            }
            Self::Native(NativeDiagnosticReport::PageWaitWriters { .. }) => {
                self.matches_writer_input(source, select(rows, TelemetryRecord::operational)?)
            }
            Self::Native(NativeDiagnosticReport::PageTaskHolders { .. }) => {
                self.matches_task_holder_input(source, select(rows, TelemetryRecord::operational)?)
            }
        };
        valid.then_some(()).ok_or_else(|| DeliveryProblem::Integrity.error())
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
