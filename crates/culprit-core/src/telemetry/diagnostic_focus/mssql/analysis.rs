use super::super::analysis::PriorEpisode;
use super::{
    DiagnosticCheckpoint, DiagnosticFocusUpdate, Result, TelemetryRecord, analyze_diagnostic_compilation_admission,
    analyze_diagnostic_memory, analyze_diagnostic_page_task_holders, analyze_diagnostic_page_wait,
    analyze_diagnostic_page_writers,
};
use crate::telemetry::FocusedAnalysis;
use crate::telemetry::FocusedAnalysisInput;

pub(crate) trait MssqlFocusFact {
    fn focused_analysis(&self) -> Option<FocusedAnalysis>;
}

impl MssqlFocusFact for crate::facts::MssqlFact {
    fn focused_analysis(&self) -> Option<FocusedAnalysis> {
        match self {
            Self::FocusedPageWaitScope { .. } => {
                Some(FocusedAnalysis::database(page, PriorEpisode::Required).with_shared_owner())
            }
            Self::FocusedCompilationAdmissionScope { .. } => {
                Some(FocusedAnalysis::database(compilation, PriorEpisode::Required).with_shared_owner())
            }
            Self::PageWaitWritersScope { .. } => Some(FocusedAnalysis::database(writers, PriorEpisode::Required)),
            Self::PageTaskHoldersScope { .. } => Some(FocusedAnalysis::database(holders, PriorEpisode::Optional)),
            Self::FocusedRequestMemoryScope { .. } => Some(FocusedAnalysis::database(memory, PriorEpisode::Required)),
            _ => None,
        }
    }
}

fn page(input: &FocusedAnalysisInput<'_>, checkpoint: &DiagnosticCheckpoint) -> Result<DiagnosticFocusUpdate> {
    let rows = input.observations(|record| record.operational()?.body.page_wait())?;
    analyze_diagnostic_page_wait(
        input.source,
        input.capture,
        &rows,
        checkpoint,
        input.analyzed_at,
        input.intent,
        input.original_activity,
    )
}

fn memory(input: &FocusedAnalysisInput<'_>, checkpoint: &DiagnosticCheckpoint) -> Result<DiagnosticFocusUpdate> {
    let rows = input.observations(|record| record.operational()?.body.execution_grant())?;
    analyze_diagnostic_memory(input.source, input.capture, &rows, checkpoint, input.analyzed_at, input.intent)
}

fn compilation(input: &FocusedAnalysisInput<'_>, checkpoint: &DiagnosticCheckpoint) -> Result<DiagnosticFocusUpdate> {
    let rows = input.observations(TelemetryRecord::operational)?;
    analyze_diagnostic_compilation_admission(
        input.source,
        input.capture,
        &rows,
        checkpoint,
        input.analyzed_at,
        input.intent,
    )
}

fn writers(input: &FocusedAnalysisInput<'_>, checkpoint: &DiagnosticCheckpoint) -> Result<DiagnosticFocusUpdate> {
    let rows = input.observations(TelemetryRecord::operational)?;
    analyze_diagnostic_page_writers(input.source, input.capture, &rows, checkpoint, input.analyzed_at, input.intent)
}

fn holders(input: &FocusedAnalysisInput<'_>, checkpoint: &DiagnosticCheckpoint) -> Result<DiagnosticFocusUpdate> {
    let rows = input.observations(TelemetryRecord::operational)?;
    analyze_diagnostic_page_task_holders(
        input.source,
        input.capture,
        &rows,
        checkpoint,
        input.analyzed_at,
        input.intent,
    )
}
