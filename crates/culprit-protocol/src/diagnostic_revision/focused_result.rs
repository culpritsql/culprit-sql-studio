//! A focused explanation can change only disposition, report and qualified recovery.
//! In particular, it cannot rewrite the original symptom, peak, native clocks or other owed questions.
use crate::{
    DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticLifecycle,
    DiagnosticRecoveryProof, collector_fleet::DiagnosticAnalysisIssue,
};
use culprit_model::identity::FocusedRequestBinding;

enum Participant {
    Unchanged,
    Uncertain,
    Gone(Box<DiagnosticEvidenceRef>),
}

pub struct FocusResult<Report> {
    analysis: DiagnosticAnalysisStatus,
    issue: Option<DiagnosticAnalysisIssue>,
    report: Option<Report>,
    participant: Participant,
}

impl<Report> FocusResult<Report> {
    pub fn analyzed(report: Report) -> Self {
        Self {
            analysis: DiagnosticAnalysisStatus::Analyzed,
            issue: None,
            report: Some(report),
            participant: Participant::Unchanged,
        }
    }

    pub fn partial(report: Option<Report>, issue: DiagnosticAnalysisIssue) -> Self {
        Self {
            analysis: DiagnosticAnalysisStatus::Partial,
            issue: Some(issue),
            report,
            participant: Participant::Unchanged,
        }
    }

    pub fn unresolved(report: Option<Report>, issue: DiagnosticAnalysisIssue) -> Self {
        Self {
            analysis: DiagnosticAnalysisStatus::Unresolved,
            issue: Some(issue),
            report,
            participant: Participant::Unchanged,
        }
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

    pub fn uncertain_participant(mut self) -> Self {
        self.participant = Participant::Uncertain;
        self
    }

    pub fn participant_gone(mut self, parent: &DiagnosticEvidenceRef) -> Self {
        self.participant = Participant::Gone(Box::new(parent.clone()));
        self
    }

    pub(super) fn install<Source, Signal, Stored: From<Report>, Stages>(
        self,
        state: &mut super::EpisodeHistory<Source, Signal, Stored, Stages>,
        input: &DiagnosticCaptureRef,
    ) {
        state.analysis = self.analysis;
        state.issue = self.issue;
        if let Some(report) = self.report {
            state.report = Some(report.into());
        }
        // An earlier native recovery and its first receipt remain immutable during historical analysis.
        if state.lifecycle == DiagnosticLifecycle::Resolved {
            return;
        }
        match self.participant {
            Participant::Unchanged => {}
            Participant::Uncertain => state.lifecycle = DiagnosticLifecycle::Uncertain,
            Participant::Gone(parent) => {
                state.lifecycle = DiagnosticLifecycle::Resolved;
                state.recovery =
                    Some(DiagnosticRecoveryProof::FocusedParticipantGone { capture: input.clone(), parent });
            }
        }
    }
}
