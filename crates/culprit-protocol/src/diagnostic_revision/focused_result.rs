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
    /// The report lacks something that the server can show at another time.
    has_gaps: bool,
    statements: Option<DiagnosticCaptureRef>,
}

impl<Report> FocusResult<Report> {
    fn new(analysis: DiagnosticAnalysisStatus, issue: Option<DiagnosticAnalysisIssue>, report: Option<Report>) -> Self {
        Self { analysis, issue, report, has_gaps: false, statements: None }
    }

    /// The same capture also has statements that the poll had named.
    pub fn with_statements(self, capture: DiagnosticCaptureRef) -> Self {
        Self { statements: Some(capture), ..self }
    }

    /// A report with gaps doesn't take the place of an earlier one.
    pub fn with_gaps(self) -> Self {
        Self { has_gaps: true, ..self }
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
        let is_late = state.issue.as_ref().is_some_and(DiagnosticAnalysisIssue::is_not_in_time);
        if let Some(report) = self.report
            && !(self.has_gaps && state.report.is_some())
        {
            state.report = Some(report.into());
        }
        if self.statements.is_some() {
            state.statements = self.statements;
        }
        // Another try wouldn't find it either once the wait is over.
        let gone = is_late || matches!(state.issue, Some(DiagnosticAnalysisIssue::NativeContextGone));
        if gone && state.lifecycle == DiagnosticLifecycle::Resolved && !state.brought_something() {
            state.analysis = DiagnosticAnalysisStatus::Unresolved;
        }
    }
}
