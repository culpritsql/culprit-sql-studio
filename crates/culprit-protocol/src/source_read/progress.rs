//! Primary analysis and finite source reads can owe work independently. Native signal bindings
//! select the question, while recovery and revision rules apply to every eligible read.
use super::{ReadFocus, ReadQuestion, SourceReadStage, SourceReadStages};
use crate::{DiagnosticAnalysisStatus, DiagnosticLifecycle, collector_fleet::DiagnosticAnalysisIssue};

/// Work justified by the signal before a source stage is enrolled.
#[derive(Clone, Copy)]
pub enum EpisodeQuestion<Question> {
    Primary,
    Followup(Question),
    Observation,
    Unsupported,
}

#[derive(PartialEq)]
pub enum StoredReport<'a, Report> {
    Original(&'a Report),
    Analysis(&'a Report),
}

pub struct ReadProgress<'a, Focus: ReadFocus<Answer>, Answer, Report> {
    pub question: EpisodeQuestion<Focus::Question>,
    pub lifecycle: DiagnosticLifecycle,
    pub analysis: DiagnosticAnalysisStatus,
    pub issue: Option<&'a DiagnosticAnalysisIssue>,
    pub report: Option<StoredReport<'a, Report>>,
    pub stages: &'a SourceReadStages<Focus, Answer>,
}

impl<Focus: ReadFocus<Answer>, Answer, Report> ReadProgress<'_, Focus, Answer, Report> {
    pub fn owes_primary_analysis(&self) -> bool {
        matches!(self.question, EpisodeQuestion::Primary)
            && self.analysis.needs_work()
            && !(self.lifecycle == DiagnosticLifecycle::Resolved
                && self.analysis == DiagnosticAnalysisStatus::Partial
                && self.report.is_some())
    }

    pub fn has_owed_question(&self, reusable: impl Fn(&Focus) -> bool) -> bool {
        if self.owes_primary_analysis() {
            return true;
        }
        if self.stages.is_empty() {
            return self.analysis.needs_work()
                && match self.question {
                    EpisodeQuestion::Followup(question) => question.can_start_during(self.lifecycle),
                    EpisodeQuestion::Observation => true,
                    EpisodeQuestion::Primary | EpisodeQuestion::Unsupported => false,
                };
        }
        self.stages.iter().any(|stage| stage.owes_work(self.lifecycle) && !reusable(&stage.focus))
    }
}

impl<Focus: ReadFocus<Answer>, Answer: PartialEq, Report: PartialEq> ReadProgress<'_, Focus, Answer, Report> {
    pub fn accepts_transition(&self, next: &Self, admits: impl Fn(&SourceReadStage<Focus, Answer>) -> bool) -> bool {
        if !self.stages.accepts_transition(next.stages, next.lifecycle) || !next.stages.iter().all(admits) {
            return false;
        }
        // A primary-only update cannot consume or advance a child. A catalog refresh can defer both.
        if matches!(self.question, EpisodeQuestion::Primary)
            && (self.stages == next.stages || self.is_admission_refresh(next))
        {
            return true;
        }
        if self.stages.is_empty() {
            return next.stages.is_empty()
                || self.report.is_none()
                || self.report == next.report && self.analysis == next.analysis && self.issue == next.issue;
        }
        self.analysis == next.analysis
            && match (&self.report, &next.report) {
                // A new native observation may update the original report without settling an owed analysis.
                (Some(StoredReport::Original(_)), Some(StoredReport::Original(_))) => self.issue == next.issue,
                _ => self.report == next.report,
            }
    }

    fn is_admission_refresh(&self, next: &Self) -> bool {
        matches!(self.analysis, DiagnosticAnalysisStatus::Pending | DiagnosticAnalysisStatus::Deferred)
            && next.analysis == DiagnosticAnalysisStatus::Deferred
            && self.report == next.report
            && self.stages.is_admission_refresh(next.stages)
    }
}
