//! A focused explanation can change only disposition, report and qualified recovery.
//! In particular, it cannot rewrite the original symptom, peak, native clocks or other owed questions.
use crate::{
    DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticLifecycle,
    DiagnosticRecoveryProof, collector_fleet::DiagnosticAnalysisIssue,
};
use culprit_model::identity::FocusedRequestBinding;

pub trait FocusedEpisode {
    type Report;

    fn focus_state(&mut self) -> FocusState<'_, Self::Report>;
}

pub struct FocusState<'a, Report> {
    pub analysis: &'a mut DiagnosticAnalysisStatus,
    pub issue: &'a mut Option<DiagnosticAnalysisIssue>,
    pub report: &'a mut Option<Report>,
    pub lifecycle: &'a mut DiagnosticLifecycle,
    pub recovery: &'a mut Option<DiagnosticRecoveryProof>,
}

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

    pub(super) fn install<Stored: From<Report>>(self, state: FocusState<'_, Stored>, input: &DiagnosticCaptureRef) {
        *state.analysis = self.analysis;
        *state.issue = self.issue;
        if let Some(report) = self.report {
            *state.report = Some(report.into());
        }
        // An earlier native recovery and its first receipt remain immutable during historical analysis.
        if *state.lifecycle == DiagnosticLifecycle::Resolved {
            return;
        }
        match self.participant {
            Participant::Unchanged => {}
            Participant::Uncertain => *state.lifecycle = DiagnosticLifecycle::Uncertain,
            Participant::Gone(parent) => {
                *state.lifecycle = DiagnosticLifecycle::Resolved;
                *state.recovery =
                    Some(DiagnosticRecoveryProof::FocusedParticipantGone { capture: input.clone(), parent });
            }
        }
    }
}
