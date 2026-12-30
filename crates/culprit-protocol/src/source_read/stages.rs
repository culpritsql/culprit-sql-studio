//! Bounded, ordered observations. Restored input may arrive out of order, but admission
//! must prove that every required prior observation already exists.
use std::marker::PhantomData;

use super::{ObservationOrdinal, ReadFocus, ReadQuestion, SourceReadStage, SourceReadStageState};
use crate::{
    DiagnosticAnalysisStatus, DiagnosticLifecycle,
    collector_fleet::DiagnosticAnalysisIssue,
    diagnostic_revision::{NotFollowed, RevisionEpisode, RevisionSignal, UnseenEnd},
    invalid_page,
};
use culprit_model::{Result, UtcInstant};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(transparent)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct SourceReadStages<Focus, Answer>(Vec<SourceReadStage<Focus, Answer>>);

impl<Focus, Answer> Default for SourceReadStages<Focus, Answer> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<Focus: ReadFocus<Answer>, Answer> SourceReadStages<Focus, Answer> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_stages(stages: Vec<SourceReadStage<Focus, Answer>>) -> Result<Self> {
        let mut result = Self::new();
        for stage in stages {
            result.restore(stage)?;
        }
        result.validate()
    }

    fn validate(self) -> Result<Self> {
        if self.is_valid() { Ok(self) } else { Err(culprit_model::locate_error!(invalid_page())) }
    }

    pub fn is_valid(&self) -> bool {
        self.len() <= Focus::STAGE_LIMIT
            && self.iter().enumerate().all(|(index, stage)| {
                stage.is_valid()
                    && self.0[..index].iter().all(|earlier| !Self::same_observation(&earlier.focus, &stage.focus))
                    && stage.focus.follows(self)
            })
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// The initial question stays available after an independently admitted continuation.
    pub fn get(&self, question: Focus::Question) -> Option<&SourceReadStage<Focus, Answer>> {
        self.iter().find(|stage| stage.focus.question() == question)
    }

    pub fn latest(&self, question: Focus::Question) -> Option<&SourceReadStage<Focus, Answer>> {
        self.iter().rev().find(|stage| stage.focus.question() == question)
    }

    pub fn get_focus(&self, focus: &Focus) -> Option<&SourceReadStage<Focus, Answer>> {
        self.iter().find(|stage| stage.focus == *focus)
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = &SourceReadStage<Focus, Answer>> + DoubleEndedIterator {
        self.0.iter()
    }

    pub fn answers(&self) -> impl Iterator<Item = (&Focus, &Answer)> {
        self.iter().filter_map(SourceReadStage::answered)
    }

    /// The first response owns the initial interpretation. A continuation can
    /// qualify that interpretation without becoming a second independent answer.
    pub fn initial(&self) -> impl Iterator<Item = &SourceReadStage<Focus, Answer>> {
        self.iter().filter(|stage| stage.focus.observation_ordinal() == ObservationOrdinal::Initial)
    }

    /// These questions, with what the same ones found out for another incident. None if that answers none of them.
    pub fn answered_by(&self, others: &Self, lifecycle: DiagnosticLifecycle) -> Option<Self>
    where
        Answer: Clone,
    {
        let answered = self.iter().map(|stage| stage.answered_by(others, lifecycle)).collect::<Vec<_>>();
        answered.iter().any(Option::is_some).then(|| {
            let stages = self.iter().zip(answered);
            Self(stages.map(|(stage, answered)| answered.unwrap_or_else(|| stage.clone())).collect())
        })
    }

    /// Whether a reader learns nothing from the next state of these questions. A question that is new says that one more
    /// thing is open.
    pub(crate) fn say_the_same(&self, next: &Self) -> bool
    where
        Answer: PartialEq,
    {
        self.len() == next.len() && self.iter().zip(next.iter()).all(|(before, after)| before.says_the_same(after))
    }

    /// Reorder pending siblings without changing the saved order or granting a route.
    pub fn admission_order(episode: &Focus::Episode) -> Vec<&SourceReadStage<Focus, Answer>> {
        let lifecycle = episode.history().lifecycle;
        let mut stages = episode
            .read_stages()
            .iter()
            .filter(|stage| {
                stage.needs_admission() && stage.owes_work(lifecycle) && !episode.has_reusable_context(&stage.focus)
            })
            .collect::<Vec<_>>();
        for from in 1..stages.len() {
            let Some(sibling) = stages[from].focus.question().admit_before() else { continue };
            if let Some(before) = stages[..from].iter().position(|stage| stage.focus.question() == sibling) {
                stages[before..=from].rotate_right(1);
            }
        }
        stages
    }

    /// The newest original may be required at enrollment. Once verified, a later
    /// observation cannot invalidate or silently replace that immutable prerequisite.
    pub(super) fn qualifies_for_enrollment(&self, focus: &Focus, episode: &Focus::Episode) -> bool {
        self.get_focus(focus).is_some()
            || super::belongs_to_episode(focus, episode)
                && (!focus.requires_latest_original() || focus.basis() == &episode.history().latest)
    }

    pub fn needs_admission(&self, focus: &Focus, lifecycle: DiagnosticLifecycle) -> bool {
        focus.question().can_start_during(lifecycle)
            && match self.get_focus(focus) {
                Some(stage) => stage.needs_admission() && !stage.cannot_start(lifecycle),
                None => {
                    (self.has_room_for(focus) || self.late_one(focus).is_some())
                        && focus.is_valid()
                        && focus.follows(self)
                }
            }
    }

    /// Enrollment cannot supply its own answer or install a continuation without its first read.
    pub fn enroll(&mut self, stage: SourceReadStage<Focus, Answer>, lifecycle: DiagnosticLifecycle) -> Result<()> {
        if !matches!(stage.state, SourceReadStageState::Pending) {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        if self.get_focus(&stage.focus).is_some() {
            return Ok(());
        }
        if !self.needs_admission(&stage.focus, lifecycle) {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        if let Some(late) = self.late_one(&stage.focus) {
            self.0.remove(late);
        }
        self.insert_ordered(stage);
        Ok(())
    }

    /// The place of the same question about an earlier request, if it came too late. This one takes the place.
    fn late_one(&self, focus: &Focus) -> Option<usize> {
        self.iter().position(|stage| stage.came_too_late() && Self::same_observation(&stage.focus, focus))
    }

    /// Whether this question came too late. The one about the next request may have its place already.
    pub fn came_too_late(&self, focus: &Focus) -> bool {
        match self.get_focus(focus) {
            Some(stage) => stage.came_too_late(),
            None => self.iter().any(|stage| Self::same_observation(&stage.focus, focus)),
        }
    }

    /// Whether this question may be missing in the next state: it came too late, and the next request took its place.
    fn makes_room_in(before: &SourceReadStage<Focus, Answer>, next: &Self) -> bool {
        let takes_its_place = |after: &SourceReadStage<Focus, Answer>| {
            after.needs_admission() && Self::same_observation(&before.focus, &after.focus)
        };
        before.came_too_late() && next.iter().any(takes_its_place)
    }

    fn has_room_for(&self, focus: &Focus) -> bool {
        self.len() < Focus::STAGE_LIMIT && self.iter().all(|existing| !Self::same_observation(&existing.focus, focus))
    }

    /// During restoration the first answer may follow its continuation on the wire.
    fn restore(&mut self, stage: SourceReadStage<Focus, Answer>) -> Result<()> {
        if !self.has_room_for(&stage.focus) || !stage.is_valid() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        self.insert_ordered(stage);
        Ok(())
    }

    fn insert_ordered(&mut self, stage: SourceReadStage<Focus, Answer>) {
        let position = stage.focus.position();
        let index = self.0.partition_point(|existing| existing.focus.position() <= position);
        self.0.insert(index, stage);
    }

    fn same_observation(left: &Focus, right: &Focus) -> bool {
        left.question() == right.question() && left.position().1 == right.position().1
    }
}

impl<Source, Signal, Report, Focus: ReadFocus<Answer>, Answer: PartialEq>
    crate::diagnostic_revision::EpisodeHistory<Source, Signal, Report, SourceReadStages<Focus, Answer>>
{
    /// Use the stored recovery, never a caller's claim about this episode.
    pub fn recover_pending_reads(&mut self) -> Result<()> {
        if self.recovery.is_none() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        self.source_reads.recover_pending(self.lifecycle)
    }

    /// The server is being asked about it, or its answer is here and nobody has looked at it yet.
    pub fn awaits_answer(&self) -> bool {
        self.analysis == DiagnosticAnalysisStatus::Collecting
            || self.source_reads.iter().any(|stage| matches!(stage.state, SourceReadStageState::Collecting))
    }

    /// Nobody reads its database any more, or the reads have missed the trouble for so long that nobody waits for its
    /// end, so it ends without a proof that the trouble is over. If a later read shows the trouble, that opens a new
    /// incident, because nobody saw what happened in between. Its questions end with this reason, except for one that
    /// is being read right now. An incident of a single capture has nothing else that could end. The caller says
    /// whether the general question is still open.
    pub fn stop_observing(&mut self, asks_in_general: bool, issue: &DiagnosticAnalysisIssue) -> Result<()>
    where
        Signal: RevisionSignal,
    {
        self.end_without_proof(DiagnosticLifecycle::NoLongerObserved, asks_in_general, issue)
    }

    /// Nobody has read its server since then, because another one answers for the database. So it ends in the same way,
    /// and it says why. If its server is read again and shows the trouble, the new incident names this one. An incident
    /// that was over before keeps its questions, because another server may still answer them.
    pub fn lose_server(
        &mut self,
        asks_in_general: bool,
        issue: &DiagnosticAnalysisIssue,
        (since, until): (&UtcInstant, &UtcInstant),
    ) -> Result<()>
    where
        Signal: RevisionSignal,
    {
        if self.can_end() {
            self.unseen_end = Some(UnseenEnd::of_other_server(since.clone(), until.clone()));
        }
        if self.unseen_end.as_ref().and_then(UnseenEnd::server_unread_since).is_some() {
            self.stop_observing(asks_in_general, issue)?;
        }
        Ok(())
    }

    /// Its steps keep breaking a rule, so it ends in the same way. If its trouble goes on, that opens a new incident.
    /// No later sample says anything about an incident of a single capture, so that one stays as it is.
    pub fn stop_following(&mut self, asks_in_general: bool, ended: NotFollowed) -> Result<()>
    where
        Signal: RevisionSignal,
    {
        if self.can_end() {
            let issue = DiagnosticAnalysisIssue::NotPlanned { rule: ended.rule.clone() };
            self.end_without_proof(DiagnosticLifecycle::NotFollowed, asks_in_general, &issue)?;
            self.not_followed = Some(ended);
        }
        Ok(())
    }

    fn can_end(&self) -> bool
    where
        Signal: RevisionSignal,
    {
        !self.lifecycle.has_ended() && !self.signal.is_capture_point()
    }

    /// Nobody asks its general question any more, for this reason. One that is being read right now still gets its answer.
    pub(crate) fn stop_asking_in_general(&mut self, issue: &DiagnosticAnalysisIssue) {
        use DiagnosticAnalysisStatus::{Deferred, Partial, Pending, Unresolved};
        match self.analysis {
            Pending | Deferred => {
                (self.analysis, self.issue) = (Unresolved, Some(issue.unless_refused(self.issue.as_ref())));
            }
            // What the answer lacked stays the reason.
            Partial if !self.brought_something() => {
                self.analysis = Unresolved;
                self.issue.get_or_insert_with(|| issue.clone());
            }
            _ => {}
        }
    }

    fn end_without_proof(
        &mut self,
        lifecycle: DiagnosticLifecycle,
        asks_in_general: bool,
        issue: &DiagnosticAnalysisIssue,
    ) -> Result<()>
    where
        Signal: RevisionSignal,
    {
        if asks_in_general {
            self.stop_asking_in_general(issue);
        }
        self.source_reads.stop_unasked(issue, self.lifecycle)?;
        if self.can_end() {
            self.lifecycle = lifecycle;
            // How long the reads missed it is the reason of such an end. Any other one needs none.
            let is_this_end =
                |unseen: &UnseenEnd| lifecycle == DiagnosticLifecycle::NoLongerObserved && unseen.until.is_some();
            self.unseen_end = self.unseen_end.take().filter(is_this_end);
        }
        Ok(())
    }
}

impl<Focus: ReadFocus<Answer>, Answer: PartialEq> SourceReadStages<Focus, Answer> {
    pub fn transition(
        &mut self,
        focus: &Focus,
        state: SourceReadStageState<Answer>,
        lifecycle: DiagnosticLifecycle,
    ) -> Result<()> {
        let stage = self
            .0
            .iter_mut()
            .find(|stage| stage.focus == *focus)
            .ok_or_else(|| culprit_model::locate_error!(invalid_page()))?;
        stage.check_transition(&state, lifecycle)?;
        stage.last_try = stage.last_try_in(&state);
        stage.state = state;
        Ok(())
    }

    /// Only pending live stages retire. Keep collecting and historical siblings intact.
    fn recover_pending(&mut self, lifecycle: DiagnosticLifecycle) -> Result<()> {
        if lifecycle != DiagnosticLifecycle::Resolved {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        // Reject the whole change before mutating any sibling.
        for stage in self.iter().filter(|stage| stage.awaits_recovery(lifecycle)) {
            stage.check_transition(&SourceReadStageState::Recovered, lifecycle)?;
        }
        for stage in self.0.iter_mut().filter(|stage| stage.awaits_recovery(lifecycle)) {
            stage.state = SourceReadStageState::Recovered;
        }
        Ok(())
    }

    fn stop_unasked(&mut self, issue: &DiagnosticAnalysisIssue, lifecycle: DiagnosticLifecycle) -> Result<()> {
        for stage in self.0.iter_mut().filter(|stage| stage.needs_admission()) {
            let stopped = SourceReadStageState::Stopped { issue: issue.unless_refused(stage.state.issue()) };
            stage.check_transition(&stopped, lifecycle)?;
            stage.state = stopped;
        }
        Ok(())
    }

    /// Whether nothing changed but that every question nobody had asked was stopped.
    pub(super) fn only_stops_unasked(&self, next: &Self) -> bool {
        let is_stopped = |state: &SourceReadStageState<Answer>| matches!(state, SourceReadStageState::Stopped { .. });
        self.only_ends(next, SourceReadStage::needs_admission, is_stopped)
    }

    /// Whether nothing changed but that the end of the incident closed every question that only a live one can answer.
    pub(super) fn only_recovers_unasked(&self, next: &Self, lifecycle: DiagnosticLifecycle) -> bool {
        self.only_ends(
            next,
            |stage| stage.awaits_recovery(lifecycle),
            |state| matches!(state, SourceReadStageState::Recovered),
        )
    }

    fn only_ends(
        &self,
        next: &Self,
        ends: impl Fn(&SourceReadStage<Focus, Answer>) -> bool,
        is_ended: impl Fn(&SourceReadStageState<Answer>) -> bool,
    ) -> bool {
        self.len() == next.len()
            && self.iter().zip(next.iter()).all(|(before, after)| {
                if ends(before) { before.focus == after.focus && is_ended(&after.state) } else { before == after }
            })
    }

    pub(super) fn accepts_transition(&self, next: &Self, lifecycle: DiagnosticLifecycle) -> bool {
        self.is_valid()
            && next.is_valid()
            && self.iter().all(|before| match next.get_focus(&before.focus) {
                Some(after) => before.accepts_next(after, lifecycle),
                None => Self::makes_room_in(before, next),
            })
            && next.iter().all(|after| {
                self.get_focus(&after.focus).is_some()
                    || (after.needs_admission() || after.asked_as.is_some())
                        && self.needs_admission(&after.focus, lifecycle)
            })
    }

    /// A catalog refresh can defer a question, but cannot replace its owner or completed answer.
    pub(super) fn is_admission_refresh(&self, next: &Self) -> bool {
        self.iter().all(|before| {
            next.get_focus(&before.focus).is_some_and(|after| {
                before == after
                    || before.needs_admission() && matches!(after.state, SourceReadStageState::Deferred { .. })
            })
        }) && next.iter().all(|after| {
            self.get_focus(&after.focus).is_some() || matches!(after.state, SourceReadStageState::Deferred { .. })
        })
    }
}

impl<'de, Focus, Answer> Deserialize<'de> for SourceReadStages<Focus, Answer>
where
    Focus: ReadFocus<Answer> + Deserialize<'de>,
    Answer: Deserialize<'de>,
{
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Stages<F, A>(PhantomData<(F, A)>);
        impl<'de, F, A> serde::de::Visitor<'de> for Stages<F, A>
        where
            F: ReadFocus<A> + Deserialize<'de>,
            A: Deserialize<'de>,
        {
            type Value = SourceReadStages<F, A>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("bounded unique source observations")
            }

            fn visit_seq<S: serde::de::SeqAccess<'de>>(
                self,
                mut values: S,
            ) -> std::result::Result<Self::Value, S::Error> {
                let mut result = SourceReadStages::new();
                while let Some(stage) = values.next_element::<SourceReadStage<F, A>>()? {
                    result.restore(stage).map_err(|_| serde::de::Error::custom("invalid source observation stages"))?;
                }
                result.validate().map_err(|_| serde::de::Error::custom("invalid source observation stages"))
            }
        }
        deserializer.deserialize_seq(Stages::<Focus, Answer>(PhantomData))
    }
}
