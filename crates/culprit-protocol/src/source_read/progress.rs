//! Primary analysis and finite source reads can owe work independently. Native signal bindings
//! select the question, while recovery and revision rules apply to every eligible read.
use super::{ObservationOrdinal, ReadEpisode, ReadFocus, ReadQuestion, SourceReadStage, SourceReadStageState};
use crate::{
    DiagnosticAnalysisStatus, DiagnosticEvidenceRef, DiagnosticLifecycle, collector_fleet::DiagnosticAnalysisIssue,
    diagnostic_revision::RevisionEpisode,
};

/// Work justified by the signal before a source stage is enrolled.
#[derive(Clone, Copy)]
pub enum EpisodeQuestion<Question> {
    Primary,
    Followup(Question),
    Observation,
    Unsupported,
}

/// Which already-observed row may justify a subsequent read. The native trigger
/// supplies the role. The episode owns the first and latest receipt identities.
#[derive(Clone, Copy)]
pub enum FollowupOrigin<'a> {
    First,
    Report(&'a DiagnosticEvidenceRef),
    Continuation,
}

#[derive(PartialEq)]
pub enum StoredReport<'a, Report> {
    Original(&'a Report),
    Analysis(&'a Report),
}

pub struct ReadProgress<'a, Focus: ReadFocus<Answer>, Answer, Report> {
    pub question: EpisodeQuestion<Focus::Question>,
    pub episode: &'a Focus::Episode,
    pub analysis: DiagnosticAnalysisStatus,
    pub issue: Option<&'a DiagnosticAnalysisIssue>,
    pub report: Option<StoredReport<'a, Report>>,
}

impl<'a, Focus: ReadFocus<Answer>, Answer, Report> ReadProgress<'a, Focus, Answer, Report> {
    fn lifecycle(&self) -> DiagnosticLifecycle {
        self.episode.history().lifecycle
    }

    /// Locate a candidate without admitting it. A continuation needs one answered
    /// initial stage and must use the latest adverse observation of a live episode.
    pub fn followup_receipt(
        &self,
        question: Focus::Question,
        origin: FollowupOrigin<'a>,
    ) -> Option<&'a DiagnosticEvidenceRef>
    where
        Focus: 'a,
        Answer: 'a,
    {
        let history = self.episode.history();
        if !question.can_start_during(history.lifecycle) || !question.accepts_engine(&history.scope.target.engine()) {
            return None;
        }
        let latest = self.episode.read_stages().latest(question);
        match origin {
            FollowupOrigin::First => latest.is_none().then_some(&history.first),
            FollowupOrigin::Report(point) => latest.is_none().then_some(point),
            FollowupOrigin::Continuation => {
                let initial = latest?;
                (history.lifecycle == DiagnosticLifecycle::Active
                    && initial.focus.observation_ordinal() == ObservationOrdinal::Initial
                    && matches!(initial.state, SourceReadStageState::Answered { .. }))
                .then_some(&history.latest)
            }
        }
    }

    pub fn qualifies_for_enrollment(&self, focus: &Focus) -> bool {
        focus.is_valid() && self.episode.read_stages().qualifies_for_enrollment(focus, self.episode)
    }

    pub fn needs_admission(&self, focus: &Focus) -> bool {
        self.episode.read_stages().needs_admission(focus, self.lifecycle())
            && self.episode.read_stages().qualifies_for_enrollment(focus, self.episode)
            && !self.episode.has_reusable_context(focus)
    }

    fn owes_stage(&self, stage: &SourceReadStage<Focus, Answer>) -> bool {
        stage.owes_work(self.lifecycle()) && !self.episode.has_reusable_context(&stage.focus)
    }

    pub fn needs_question(&self, focus: &Focus) -> bool {
        self.episode.read_stages().get_focus(focus).is_some_and(|stage| self.owes_stage(stage))
    }

    pub fn context_permits(&self, focus: &Focus, state: &SourceReadStageState<Answer>) -> bool {
        !matches!(state, SourceReadStageState::Collecting) || !self.episode.has_reusable_context(focus)
    }

    pub fn owes_primary_analysis(&self) -> bool {
        matches!(self.question, EpisodeQuestion::Primary)
            && self.analysis.needs_work()
            && !(self.lifecycle() == DiagnosticLifecycle::Resolved
                && self.analysis == DiagnosticAnalysisStatus::Partial
                && self.report.is_some())
    }

    pub fn has_owed_question(&self) -> bool {
        if self.owes_primary_analysis() {
            return true;
        }
        if self.episode.read_stages().is_empty() {
            return self.analysis.needs_work()
                && match self.question {
                    EpisodeQuestion::Followup(question) => question.can_start_during(self.lifecycle()),
                    EpisodeQuestion::Observation => true,
                    EpisodeQuestion::Primary | EpisodeQuestion::Unsupported => false,
                };
        }
        self.episode.read_stages().iter().any(|stage| self.owes_stage(stage))
    }
}

impl<Focus: ReadFocus<Answer>, Answer: PartialEq, Report: PartialEq> ReadProgress<'_, Focus, Answer, Report> {
    pub fn accepts_transition(&self, next: &Self) -> bool {
        let current = self.episode.read_stages();
        let proposed = next.episode.read_stages();
        // The new revision supplies the candidate original. Only context already
        // reusable on the previous revision can prohibit a new collecting stage.
        if !current.accepts_transition(proposed, next.lifecycle())
            || !proposed.iter().all(|stage| {
                current.qualifies_for_enrollment(&stage.focus, next.episode)
                    && self.context_permits(&stage.focus, &stage.state)
            })
        {
            return false;
        }
        // A primary-only update cannot consume or advance a child. A catalog refresh can defer both.
        if matches!(self.question, EpisodeQuestion::Primary) && (current == proposed || self.is_admission_refresh(next))
        {
            return true;
        }
        if current.is_empty() {
            return proposed.is_empty()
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
            && self.episode.read_stages().is_admission_refresh(next.episode.read_stages())
    }
}
