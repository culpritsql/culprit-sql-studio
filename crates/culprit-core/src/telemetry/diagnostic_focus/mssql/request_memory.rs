//! Generation-bound grant follow-ups retain a later native point without rewriting the original symptom.
use super::{
    CollectionDescription, DiagnosticCaptureRef, DiagnosticCheckpoint, DiagnosticFocusUpdate,
    DiagnosticInvestigationIntent, DiagnosticOriginalRow, Result, focused_checkpoint, invalid,
};
use crate::telemetry::{ActivityRequestMemoryFocusResult, EngineDiagnosis};
use culprit_mssql::own_focus;
use culprit_mssql::request_work::memory::{MAX_REQUEST_MEMORY_OBSERVATIONS, receipts::GrantReceipts};

impl CollectionDescription {
    /// Live analysis and replay authenticate the same bounded grant point before assigning roles.
    pub(in crate::telemetry) fn request_memory_input<'r>(
        &self,
        input: &DiagnosticCaptureRef,
        rows: &[DiagnosticOriginalRow<'r>],
    ) -> Result<(&ActivityRequestMemoryFocusResult, Option<GrantReceipts<'r>>)> {
        let Some((snapshot, result)) = self.focused_request_memory_result() else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        let count = snapshot.records as usize;
        if count > MAX_REQUEST_MEMORY_OBSERVATIONS || !self.observation.covers_request() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        if rows.len() != count {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let point = result.point().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        let grants = rows
            .iter()
            .map(|row| {
                let grant = row
                    .verify(self, input)?
                    .operational()
                    .and_then(|observation| observation.body.execution_grant())
                    .ok_or_else(|| culprit_model::locate_error!(invalid()))?;
                Ok((row.reference, grant))
            })
            .collect::<Result<Vec<_>>>()?;
        let receipts = point.receipts(&grants)?;
        Ok((result, receipts))
    }
}

pub fn analyze_diagnostic_memory(
    source: &CollectionDescription,
    input: &DiagnosticCaptureRef,
    rows: &[DiagnosticOriginalRow<'_>],
    previous: &DiagnosticCheckpoint,
    analyzed_at: &str,
    intent: Option<&DiagnosticInvestigationIntent>,
) -> Result<DiagnosticFocusUpdate> {
    let checkpoint = focused_checkpoint(source, input, previous, analyzed_at, intent)?;
    let (result, receipts) = source.request_memory_input(input, rows)?;
    let update = checkpoint.apply(
        [&result.focus.parent],
        |before| {
            before.analysis.needs_work() && before.is_valid() && own_focus::asks_about_memory(before, &result.focus)
        },
        |before| Ok(result.memory_analysis(input, receipts.as_ref(), &before.latest)?.map(EngineDiagnosis::from)),
    )?;
    super::super::blocking::with_texts_remembered(update, result.read(input).as_ref())
}
