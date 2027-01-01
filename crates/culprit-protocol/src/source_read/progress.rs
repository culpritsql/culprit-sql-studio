//! Primary analysis and finite source reads can owe work independently. Native signal bindings
//! select the question, while recovery and revision rules apply to every eligible read.
use super::{ObservationOrdinal, ReadFocus, ReadQuestion, SourceReadStage, SourceReadStageState};
use crate::{
    DiagnosticAnalysisStatus, DiagnosticEvidenceRef, DiagnosticLifecycle,
    diagnostic_revision::{ReportOrigin, RevisionEpisode},
};

/// Work justified by the signal before a source stage is enrolled.
#[derive(Clone, Copy)]
pub enum EpisodeQuestion {
    Primary,
    Observation,
}

/// Which already-observed row may justify a subsequent read. The native trigger
/// supplies the role. The episode owns the first and latest receipt identities.
#[derive(Clone, Copy)]
pub enum FollowupOrigin<'a> {
    First,
    Report(&'a DiagnosticEvidenceRef),
    Continuation,
}

pub struct ReadProgress<'a, Focus: ReadFocus<Answer>, Answer> {
    pub question: EpisodeQuestion,
    pub episode: &'a Focus::Episode,
}

impl<'a, Focus: ReadFocus<Answer>, Answer> ReadProgress<'a, Focus, Answer> {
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
            && !self.waits_for_another_look(focus)
    }

    /// Nobody could tell whether its last answer is from the run in which the trouble was seen. Another answer before the
    /// next look at the trouble would say no more.
    fn waits_for_another_look(&self, focus: &Focus) -> bool {
        let stage = self.episode.read_stages().get_focus(focus);
        let seen_at = stage.and_then(|stage| stage.unproven_try()?.waits_for_a_look_after());
        seen_at.is_some_and(|seen_at| self.episode.history().last_seen_at.datetime() <= seen_at.datetime())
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
        let history = self.episode.history();
        matches!(self.question, EpisodeQuestion::Primary) && history.analysis.needs_work() && !self.ended_with_a_part()
    }

    /// What it found out so far is all that anybody will know.
    fn ended_with_a_part(&self) -> bool {
        let history = self.episode.history();
        history.lifecycle.has_ended()
            && history.analysis == DiagnosticAnalysisStatus::Partial
            && history.brought_something()
    }

    pub fn has_owed_question(&self) -> bool {
        if self.owes_primary_analysis() {
            return true;
        }
        if self.episode.read_stages().is_empty() {
            return self.episode.history().analysis.needs_work()
                && matches!(self.question, EpisodeQuestion::Observation)
                && !self.ended_with_a_part();
        }
        self.episode.read_stages().iter().any(|stage| self.owes_stage(stage))
    }
}

impl<Focus: ReadFocus<Answer>, Answer: PartialEq> ReadProgress<'_, Focus, Answer> {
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
        if self.ends_every_question(next) {
            return true;
        }
        // A primary-only update cannot consume or advance a child. A catalog refresh can defer both.
        if matches!(self.question, EpisodeQuestion::Primary) && (current == proposed || self.is_admission_refresh(next))
        {
            return true;
        }
        let before = self.episode.history();
        let after = next.episode.history();
        if current.is_empty() {
            return proposed.is_empty()
                || before.report.is_none()
                || before.report == after.report && before.analysis == after.analysis && before.issue == after.issue;
        }
        if before.analysis != after.analysis {
            return false;
        }
        // A new native observation may update the original report without settling an owed analysis.
        if before.report_origin() == Some(ReportOrigin::Original)
            && after.report_origin() == Some(ReportOrigin::Original)
        {
            before.issue == after.issue
        } else {
            before.report == after.report
        }
    }

    /// Nobody will ask any more, because nobody reads the database or because the incident is over. Only that ends the
    /// general question together with the follow-ups.
    fn ends_every_question(&self, next: &Self) -> bool {
        let (before, after) = (self.episode.history(), next.episode.history());
        let is_open = before.analysis.needs_work() && before.analysis != DiagnosticAnalysisStatus::Collecting;
        let keeps_its_answer = before.analysis == after.analysis && before.issue == after.issue;
        before.report == after.report
            && (keeps_its_answer || is_open && after.analysis == DiagnosticAnalysisStatus::Unresolved)
            && (before.source_reads.only_stops_unasked(&after.source_reads)
                || !before.lifecycle.has_ended()
                    && after.lifecycle == DiagnosticLifecycle::Resolved
                    && before.source_reads.only_recovers_unasked(&after.source_reads, after.lifecycle))
    }

    fn is_admission_refresh(&self, next: &Self) -> bool {
        let before = self.episode.history();
        let after = next.episode.history();
        matches!(before.analysis, DiagnosticAnalysisStatus::Pending | DiagnosticAnalysisStatus::Deferred)
            && after.analysis == DiagnosticAnalysisStatus::Deferred
            && before.report == after.report
            && before.source_reads.is_admission_refresh(&after.source_reads)
    }
}
