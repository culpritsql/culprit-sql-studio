//! SQL Server focused diagnostic follow-up transitions (page waits, compiler admission, page writers, task holders).
use super::{DiagnosticCheckpoint, DiagnosticFocusUpdate, ReferencedObservation, focused_checkpoint, invalid};
use crate::telemetry::{
    CollectionDescription, DiagnosticInvestigationIntent, DiagnosticOriginalRow, PageWaitObservation,
    SourceObservation, TelemetryRecord,
};
use culprit_model::error::Result;
use culprit_protocol::DiagnosticCaptureRef;

pub(super) mod analysis;
pub(crate) use analysis::MssqlFocusFact;
mod compiler_admission;
mod page_writers;
mod request_memory;
mod task_holders;
pub use compiler_admission::{DiagnosticCompilerRow, analyze_diagnostic_compilation_admission};
pub use page_writers::analyze_diagnostic_page_writers;
pub use request_memory::analyze_diagnostic_memory;
pub use task_holders::analyze_diagnostic_page_task_holders;

pub type DiagnosticFocusRow<'a> = ReferencedObservation<'a, PageWaitObservation>;

/// Verify the exact admitted execution before a shared observation can revise a database incident.
pub fn analyze_diagnostic_page_wait(
    source: &CollectionDescription,
    input: &DiagnosticCaptureRef,
    rows: &[DiagnosticOriginalRow<'_>],
    previous: &DiagnosticCheckpoint,
    analyzed_at: &str,
    intent: Option<&DiagnosticInvestigationIntent>,
    original_activity: Option<&crate::telemetry::ActivityFrameEvidence<'_>>,
) -> Result<DiagnosticFocusUpdate> {
    let checkpoint = focused_checkpoint(source, input, previous, analyzed_at, intent)?;
    let SourceObservation::Snapshot {
        snapshot: _,
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedPageWaitScope { result })),
    } = &source.observation
    else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    let row = if let Some(row) = source.focused_point(input, rows)? {
        let page = row
            .observation
            .body
            .page_wait()
            .filter(|page| result.accepts_observation(page))
            .ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        Some((row.reference, page))
    } else {
        None
    };
    checkpoint.apply(
        [&result.focus.participant().parent],
        |before| before.analysis.needs_work() && before.matches_page_wait_focus(&result.focus),
        |before| {
            let contexts = match (row, original_activity) {
                (Some((_, point)), Some(frame)) => {
                    crate::page_wait_blocking_participation(source, point, result.focus.participant(), frame)?
                        .references()
                        .cloned()
                        .collect()
                }
                _ => Vec::new(),
            };
            Ok(result.page_analysis(source, row, &before.last_seen_at, contexts))
        },
    )
}
