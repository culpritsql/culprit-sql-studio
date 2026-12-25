//! A focused explanation can change only disposition and report. It cannot rewrite the original symptom, peak, native
//! clocks or other owed questions, and it says nothing about whether the trouble goes on. The polls do.
use crate::{DiagnosticAnalysisStatus, collector_fleet::DiagnosticAnalysisIssue};
use culprit_model::identity::FocusedRequestBinding;

pub struct FocusResult<Report> {
    analysis: DiagnosticAnalysisStatus,
    issue: Option<DiagnosticAnalysisIssue>,
    report: Option<Report>,
}

impl<Report> FocusResult<Report> {
    pub fn analyzed(report: Report) -> Self {
        Self { analysis: DiagnosticAnalysisStatus::Analyzed, issue: None, report: Some(report) }
    }

    pub fn partial(report: Option<Report>, issue: DiagnosticAnalysisIssue) -> Self {
        Self { analysis: DiagnosticAnalysisStatus::Partial, issue: Some(issue), report }
    }

    pub fn unresolved(report: Option<Report>, issue: DiagnosticAnalysisIssue) -> Self {
        Self { analysis: DiagnosticAnalysisStatus::Unresolved, issue: Some(issue), report }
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
    }
}
