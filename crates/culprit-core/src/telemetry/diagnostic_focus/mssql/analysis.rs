use super::super::analysis::PriorEpisode;
use super::{
    DiagnosticCheckpoint, DiagnosticFocusUpdate, Result, TelemetryRecord, analyze_diagnostic_compilation_admission,
    analyze_diagnostic_memory, analyze_diagnostic_page_task_holders, analyze_diagnostic_page_wait,
    analyze_diagnostic_page_writers,
};
use crate::telemetry::FocusedAnalysis;
use crate::telemetry::{FocusedAnalysisInput, observe_diagnostic_page_tasks};
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::{MAX_DIAGNOSTIC_INPUTS, collector_diagnostics::RetainedRoute};

pub(crate) trait MssqlFocusFact {
    fn focused_analysis(&self) -> Option<FocusedAnalysis<'_>>;
}

impl MssqlFocusFact for crate::facts::MssqlFact {
    fn focused_analysis(&self) -> Option<FocusedAnalysis<'_>> {
        match self {
            Self::FocusedPageWaitScope { result } => Some(
                FocusedAnalysis::database(page, PriorEpisode::Required)
                    .with_shared_owner()
                    .with_retained(RetainedRoute::AttachContext(&result.focus.participant().parent)),
            ),
            Self::FocusedCompilationAdmissionScope { .. } => Some(
                FocusedAnalysis::database(compilation, PriorEpisode::Required)
                    .with_shared_owner()
                    .with_retained(RetainedRoute::QualifyQuestions),
            ),
            Self::PageWaitTargetsScope { original_activity: Some(activity), .. } => Some(
                FocusedAnalysis::database(tasks, PriorEpisode::Optional)
                    .with_retained(RetainedRoute::PairedActivity(activity)),
            ),
            Self::PageWaitWritersScope { .. } => Some(
                FocusedAnalysis::database(writers, PriorEpisode::Required).with_retained(RetainedRoute::VerifyParents),
            ),
            Self::PageTaskHoldersScope { .. } => Some(
                FocusedAnalysis::database(holders, PriorEpisode::Optional).with_retained(RetainedRoute::VerifyParents),
            ),
            Self::FocusedRequestMemoryScope { .. } => Some(FocusedAnalysis::database(memory, PriorEpisode::Required)),
            _ => None,
        }
    }
}

fn tasks(input: &FocusedAnalysisInput<'_>, checkpoint: &DiagnosticCheckpoint) -> Result<DiagnosticFocusUpdate> {
    let original =
        input.original_activity.ok_or_else(|| culprit_model::locate_error!(DeliveryProblem::Integrity.error()))?;
    if input.rows.len() > MAX_DIAGNOSTIC_INPUTS {
        return Err(culprit_model::locate_error!(DeliveryProblem::Capacity.error()));
    }
    let rows = input.observations(|record| record.operational()?.body.page_wait())?;
    let update = observe_diagnostic_page_tasks(
        input.source,
        input.capture,
        &rows,
        original,
        Some(checkpoint),
        input.analyzed_at,
        input.intent,
    )?;
    Ok(DiagnosticFocusUpdate { revisions: update.revisions, checkpoint: update.checkpoint })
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
