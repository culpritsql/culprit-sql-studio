//! SQL Server focused diagnostic follow-up transitions (page waits, compiler admission, page writers, task holders).
use super::{DiagnosticCheckpoint, DiagnosticFocusUpdate, ReferencedObservation, focused_checkpoint, invalid};
use crate::telemetry::NativeDiagnosticReport;
use crate::telemetry::{
    ActivityWaitFocusResult, CollectionDescription, DiagnosticEpisode, DiagnosticInvestigationIntent,
    DiagnosticRecoveryProof, DiagnosticReport, PageWaitObservation, SourceObservation, TelemetryRecord,
    supports_page_wait_writers,
};
use culprit_model::ObservationBounds;
use culprit_model::error::Result;
use culprit_mssql::request_work::page_waits::{PageWaitRequestState, PageWaitResolution};
use culprit_mssql_portable::reports::focus::FocusSourceState;
use culprit_protocol::DiagnosticCaptureRef;
use culprit_protocol::{DiagnosticAnalysisStatus, DiagnosticLifecycle, collector_fleet::DiagnosticAnalysisIssue};

pub(super) mod analysis;
pub(crate) use analysis::MssqlFocusFact;
mod compiler_admission;
mod page_writers;
mod request_memory;
mod task_holders;
pub use compiler_admission::{DiagnosticCompilerRow, analyze_diagnostic_compilation_admission};
pub use page_writers::{DiagnosticPageWriterRow, analyze_diagnostic_page_writers};
pub use request_memory::{DiagnosticMemoryRow, analyze_diagnostic_memory};
pub use task_holders::{DiagnosticPageTaskHolderRow, analyze_diagnostic_page_task_holders};

pub type DiagnosticFocusRow<'a> = ReferencedObservation<'a, PageWaitObservation>;

/// Verify the exact admitted execution before a shared observation can revise a database incident.
pub fn analyze_diagnostic_page_wait(
    source: &CollectionDescription,
    input: &DiagnosticCaptureRef,
    rows: &[DiagnosticFocusRow<'_>],
    previous: &DiagnosticCheckpoint,
    analyzed_at: &str,
    intent: Option<&DiagnosticInvestigationIntent>,
) -> Result<DiagnosticFocusUpdate> {
    let checkpoint = focused_checkpoint(source, input, previous, analyzed_at, intent)?;
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedPageWaitScope { result })),
    } = &source.observation
    else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    if !source.observation.covers_request() || rows.len() > 1 || rows.len() != snapshot.records as usize {
        return Err(culprit_model::locate_error!(invalid()));
    }
    for row in rows {
        if row.reference.capture_ref() != *input || !result.accepts_observation(row.observation) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        row.reference.validate_canonical_record(
            source,
            &TelemetryRecord::Operational(crate::Observation::sample(
                row.observation.source.clone(),
                row.observation.key()?,
                crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWait(
                    Box::new(row.observation.clone()),
                ))),
            )),
        )?;
    }
    checkpoint.apply(
        [&result.focus.participant().parent],
        |before| before.analysis.needs_work() && before.matches_page_wait_focus(&result.focus),
        |next| {
            apply_result(next, source, result, input, rows.first());
            Ok(())
        },
    )
}

fn apply_result(
    episode: &mut DiagnosticEpisode,
    source: &CollectionDescription,
    result: &ActivityWaitFocusResult,
    input: &DiagnosticCaptureRef,
    row: Option<&DiagnosticFocusRow<'_>>,
) {
    if let Some(row) = row {
        episode.report = Some(DiagnosticReport::Native(NativeDiagnosticReport::PageWait {
            observation: row.reference.clone(),
            blocking_contexts: vec![],
        }));
        let writer_question = supports_page_wait_writers(source, row.observation, &result.focus);
        episode.analysis = if row.observation.target.is_some() && !writer_question {
            DiagnosticAnalysisStatus::Analyzed
        } else {
            DiagnosticAnalysisStatus::Partial
        };
        episode.issue = match row.observation.resolution {
            PageWaitResolution::ObservedAtBothBounds => {
                writer_question.then_some(DiagnosticAnalysisIssue::EvidenceUnavailable)
            }
            PageWaitResolution::Limit => Some(DiagnosticAnalysisIssue::BudgetExhausted),
            PageWaitResolution::Unsupported | PageWaitResolution::OutsideDatabase => {
                Some(DiagnosticAnalysisIssue::Unsupported)
            }
            _ => Some(DiagnosticAnalysisIssue::EvidenceUnavailable),
        };
    } else {
        episode.analysis = DiagnosticAnalysisStatus::Unresolved;
        episode.issue = Some(match (result.source, result.request) {
            (FocusSourceState::Changed, _) => DiagnosticAnalysisIssue::SourceChanged,
            (FocusSourceState::Matched, PageWaitRequestState::Missing | PageWaitRequestState::Changed) => {
                DiagnosticAnalysisIssue::NativeContextGone
            }
            _ => DiagnosticAnalysisIssue::EvidenceUnavailable,
        });
    }
    // A delayed lookup remains historical evidence; it cannot clear or weaken a newer native observation.
    if ObservationBounds::new(&episode.last_seen_at, &result.observed_until).is_none() {
        return;
    }
    if episode.lifecycle != DiagnosticLifecycle::Resolved
        && result.source == FocusSourceState::Matched
        && result.request == PageWaitRequestState::Missing
    {
        episode.lifecycle = DiagnosticLifecycle::Resolved;
        episode.recovery = Some(DiagnosticRecoveryProof::FocusedParticipantGone {
            capture: input.clone(),
            parent: Box::new(result.focus.participant().parent.clone()),
        });
    } else if episode.lifecycle != DiagnosticLifecycle::Resolved && !result.permits_page_lookup() {
        episode.lifecycle = DiagnosticLifecycle::Uncertain;
    }
}
