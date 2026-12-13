//! Generation-bound grant follow-ups retain a later native point without rewriting the original symptom.
use super::{
    CollectionDescription, DiagnosticAnalysisIssue, DiagnosticAnalysisStatus, DiagnosticCaptureRef,
    DiagnosticCheckpoint, DiagnosticFocusUpdate, DiagnosticInvestigationIntent, DiagnosticReport,
    ReferencedObservation, Result, TelemetryRecord, focused_checkpoint, invalid,
};
use crate::telemetry::NativeDiagnosticReport;
use crate::telemetry::{ActivityRequestMemoryFocusResult, ExecutionGrantObservation, MAX_DIAGNOSTIC_INPUTS};
use culprit_mssql::request_work::memory::{MAX_REQUEST_MEMORY_OBSERVATIONS, receipts::GrantReceipts};
use culprit_mssql_portable::reports::focus::FocusSourceState;
use culprit_protocol::DiagnosticEvidenceRef;

pub type DiagnosticMemoryRow<'a> = ReferencedObservation<'a, ExecutionGrantObservation>;

impl CollectionDescription {
    /// Live analysis and replay authenticate the same bounded grant point before assigning roles.
    pub(in crate::telemetry) fn request_memory_input<'r>(
        &self,
        rows: impl IntoIterator<Item = (&'r DiagnosticEvidenceRef, &'r ExecutionGrantObservation)>,
    ) -> Result<(&ActivityRequestMemoryFocusResult, Option<GrantReceipts<'r>>)> {
        let Some((snapshot, result)) = self.focused_request_memory_result() else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        let count = snapshot.records as usize;
        if count > MAX_REQUEST_MEMORY_OBSERVATIONS || !self.observation.covers_request() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let rows = rows.into_iter().take(count + 1).collect::<Vec<_>>();
        if rows.len() != count {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let point = result.point().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        let receipts = point.receipts(&rows)?;
        for (reference, row) in rows {
            reference.validate_canonical_record(
                self,
                &TelemetryRecord::Operational(crate::Observation::engine_sample(
                    row.source.clone(),
                    row.key()?,
                    crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::ExecutionGrant(Box::new(row.clone()))),
                )),
            )?;
        }
        Ok((result, receipts))
    }
}

pub fn analyze_diagnostic_memory(
    source: &CollectionDescription,
    input: &DiagnosticCaptureRef,
    rows: &[DiagnosticMemoryRow<'_>],
    previous: &DiagnosticCheckpoint,
    analyzed_at: &str,
    intent: Option<&DiagnosticInvestigationIntent>,
) -> Result<DiagnosticFocusUpdate> {
    let checkpoint = focused_checkpoint(source, input, previous, analyzed_at, intent)?;
    if rows.len() > MAX_REQUEST_MEMORY_OBSERVATIONS || rows.iter().any(|row| !row.reference.belongs_to(input)) {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let (result, receipts) = source.request_memory_input(rows.iter().map(|row| (row.reference, row.observation)))?;
    checkpoint.apply(
        [&result.focus.parent],
        |before| before.analysis.needs_work() && before.matches_request_memory_focus(&result.focus),
        |next| {
            if let Some(receipts) = &receipts {
                let mut inputs = std::collections::BTreeSet::new();
                for reference in receipts.references().chain([&result.focus.parent, &next.latest]) {
                    inputs.insert(reference.key()?);
                    if inputs.len() > MAX_DIAGNOSTIC_INPUTS {
                        break;
                    }
                }
                if inputs.len() > MAX_DIAGNOSTIC_INPUTS {
                    next.analysis = DiagnosticAnalysisStatus::Unresolved;
                    next.issue = Some(DiagnosticAnalysisIssue::BudgetExhausted);
                } else {
                    next.report = Some(DiagnosticReport::Native(NativeDiagnosticReport::RequestMemory {
                        observation: receipts.subject().clone(),
                        peers: receipts.peers().cloned().collect(),
                    }));
                    next.analysis = DiagnosticAnalysisStatus::Analyzed;
                    next.issue = None;
                }
            } else {
                next.analysis = DiagnosticAnalysisStatus::Unresolved;
                next.issue = Some(if result.source == FocusSourceState::Changed {
                    DiagnosticAnalysisIssue::SourceChanged
                } else {
                    DiagnosticAnalysisIssue::EvidenceUnavailable
                });
            }
            // No grant row establishes neither request disappearance nor recovery from the original wait.
            Ok(())
        },
    )
}
