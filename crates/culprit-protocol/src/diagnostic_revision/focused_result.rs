//! A focused explanation can change only disposition and report. It cannot rewrite the original symptom, peak, native
//! clocks or other owed questions, and it says nothing about whether the trouble goes on. The polls do.
use crate::{
    DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticLifecycle, collector_fleet::DiagnosticAnalysisIssue,
};
use culprit_model::identity::FocusedRequestBinding;

pub struct FocusResult<Report> {
    analysis: DiagnosticAnalysisStatus,
    issue: Option<DiagnosticAnalysisIssue>,
    report: Option<Report>,
    statements: Option<DiagnosticCaptureRef>,
}

impl<Report> FocusResult<Report> {
    fn new(analysis: DiagnosticAnalysisStatus, issue: Option<DiagnosticAnalysisIssue>, report: Option<Report>) -> Self {
        Self { analysis, issue, report, statements: None }
    }

    /// The same capture also has statements that the poll had named.
    pub fn with_statements(self, capture: DiagnosticCaptureRef) -> Self {
        Self { statements: Some(capture), ..self }
    }

    pub fn analyzed(report: Report) -> Self {
        Self::new(DiagnosticAnalysisStatus::Analyzed, None, Some(report))
    }

    pub fn partial(report: Option<Report>, issue: DiagnosticAnalysisIssue) -> Self {
        Self::new(DiagnosticAnalysisStatus::Partial, Some(issue), report)
    }

    pub fn unresolved(report: Option<Report>, issue: DiagnosticAnalysisIssue) -> Self {
        Self::new(DiagnosticAnalysisStatus::Unresolved, Some(issue), report)
    }

    /// Missing detail at a later guard never establishes recovery from an earlier symptom.
    pub fn missing_detail(binding: FocusedRequestBinding) -> Self {
        let issue = match binding {
            FocusedRequestBinding::ParticipantMissing | FocusedRequestBinding::ParticipantChanged => {
                DiagnosticAnalysisIssue::NativeContextGone
            }
            _ => DiagnosticAnalysisIssue::EvidenceUnavailable,
        };
        Self::partial(None, issue)
    }

    pub(super) fn install<Source, Signal, Stored: From<Report>, Stages>(
        self,
        state: &mut super::EpisodeHistory<Source, Signal, Stored, Stages>,
    ) {
        state.analysis = self.analysis;
        state.issue = self.issue;
        if let Some(report) = self.report {
            state.report = Some(report.into());
        }
        if self.statements.is_some() {
            state.statements = self.statements;
        }
        // Another try wouldn't find it either once the wait is over.
        let gone = matches!(state.issue, Some(DiagnosticAnalysisIssue::NativeContextGone));
        if gone && state.lifecycle == DiagnosticLifecycle::Resolved && !state.brought_something() {
            state.analysis = DiagnosticAnalysisStatus::Unresolved;
        }
    }
}
