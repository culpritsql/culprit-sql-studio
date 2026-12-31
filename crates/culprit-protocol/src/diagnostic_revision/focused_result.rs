//! A focused explanation can change only disposition and report. It cannot rewrite the original symptom, peak, native
//! clocks or other owed questions, and it says nothing about whether the trouble goes on. The polls do.
use super::{
    NativeAnswer, RevisionEvidence,
    kept_answers::{NewAnswer, keep},
};
use crate::{DiagnosticAnalysisStatus, DiagnosticEvidenceRef, collector_fleet::DiagnosticAnalysisIssue};
use culprit_model::{Result, identity::FocusedRequestBinding};

#[derive(Clone, Debug, PartialEq)]
pub struct FocusResult<Report> {
    analysis: DiagnosticAnalysisStatus,
    issue: Option<DiagnosticAnalysisIssue>,
    report: Option<Report>,
    /// The report lacks something that the server can show at another time.
    has_gaps: bool,
    answer: Option<NewAnswer>,
}

impl<Report> FocusResult<Report> {
    fn new(analysis: DiagnosticAnalysisStatus, issue: Option<DiagnosticAnalysisIssue>, report: Option<Report>) -> Self {
        Self { analysis, issue, report, has_gaps: false, answer: None }
    }

    /// What the same capture says about the sessions that the question named.
    pub fn with_answer(self, answer: NewAnswer) -> Self {
        Self { answer: Some(answer), ..self }
    }

    /// A report with gaps doesn't take the place of an earlier one.
    pub fn with_gaps(self) -> Self {
        Self { has_gaps: true, ..self }
    }

    /// An engine answers with a report of its own. The incident keeps it as one of all engines' reports.
    pub fn map<Shared>(self, shared: impl FnOnce(Report) -> Shared) -> FocusResult<Shared> {
        let Self { analysis, issue, report, has_gaps, answer } = self;
        FocusResult { analysis, issue, report: report.map(shared), has_gaps, answer }
    }

    pub fn report(&self) -> Option<&Report> {
        self.report.as_ref()
    }

    /// A report of more rows than one revision can name, beside `others`, is left out. What the same capture says about
    /// the sessions stays.
    pub fn within_input_budget<'r>(self, others: impl IntoIterator<Item = &'r DiagnosticEvidenceRef>) -> Result<Self>
    where
        Report: NativeAnswer,
    {
        let fits = match &self.report {
            Some(report) => {
                let others = others.into_iter().map(|reference| -> &DiagnosticEvidenceRef { reference });
                RevisionEvidence::within_input_budget(report.inputs().references().chain(others))?
            }
            None => true,
        };
        if fits {
            return Ok(self);
        }
        Ok(Self { answer: self.answer, ..Self::unresolved(None, DiagnosticAnalysisIssue::BudgetExhausted) })
    }

    pub fn analyzed(report: Report) -> Self {
        Self::new(DiagnosticAnalysisStatus::Analyzed, None, Some(report))
    }

    /// The answer is all that was asked for. It says more about those whom the poll saw, and has no report of its own.
    pub fn answered(answer: NewAnswer) -> Self {
        Self::new(DiagnosticAnalysisStatus::Recorded, None, None).with_answer(answer)
    }

    /// A preliminary lookup can add evidence or record an omission. The primary question
    /// is still pending, even when the next poll shows the wait has ended.
    pub fn awaiting_context(issue: Option<DiagnosticAnalysisIssue>) -> Self {
        Self::new(DiagnosticAnalysisStatus::Pending, issue, None)
    }

    pub fn partial(report: Option<Report>, issue: DiagnosticAnalysisIssue) -> Self {
        Self::new(DiagnosticAnalysisStatus::Partial, Some(issue), report)
    }

    pub fn unresolved(report: Option<Report>, issue: DiagnosticAnalysisIssue) -> Self {
        Self::new(DiagnosticAnalysisStatus::Unresolved, Some(issue), report)
    }

    /// Missing detail at a later guard never establishes recovery from an earlier symptom.
    pub fn missing_detail(binding: FocusedRequestBinding) -> Self {
        let issue = match binding.is_gone() {
            true => DiagnosticAnalysisIssue::NativeContextGone,
            false => DiagnosticAnalysisIssue::EvidenceUnavailable,
        };
        Self::partial(None, issue)
    }

    pub(super) fn install<Source, Signal, Stored: From<Report>, Stages>(
        self,
        state: &mut super::EpisodeHistory<Source, Signal, Stored, Stages>,
    ) {
        // A preliminary lookup can also come after a try of the primary question. What that one came to stays.
        let after_a_try =
            matches!(state.analysis, DiagnosticAnalysisStatus::Deferred | DiagnosticAnalysisStatus::Partial);
        if self.analysis != DiagnosticAnalysisStatus::Pending || !after_a_try {
            state.analysis = self.analysis;
            state.issue = self.issue;
        }
        let is_late = state.issue.as_ref().is_some_and(DiagnosticAnalysisIssue::is_not_in_time);
        if let Some(report) = self.report
            && !(self.has_gaps && state.report.is_some())
        {
            state.report = Some(report.into());
        }
        if let Some(answer) = self.answer {
            keep(&mut state.answers, answer);
        }
        // Another try wouldn't find it either once the wait is over.
        let gone = is_late || matches!(state.issue, Some(DiagnosticAnalysisIssue::NativeContextGone));
        if state.analysis == DiagnosticAnalysisStatus::Partial
            && gone
            && state.lifecycle.has_ended()
            && !state.brought_something()
        {
            state.analysis = DiagnosticAnalysisStatus::Unresolved;
        }
    }
}

#[cfg(test)]
mod tests;
