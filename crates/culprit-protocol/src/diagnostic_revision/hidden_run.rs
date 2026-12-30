//! A server can hide when it was started. Its sessions still have keys of their own, so whatever is about a session goes on
//! and ends by its key. Anything else that the polls see again, for example a page that many wait for, can be from the run
//! after a restart. The incident goes on then, and says between which two polls nobody knows it.
use super::{AfterRestart, EpisodeHistory, RevisionSignal};
use crate::activity::ActivityRequestFocus;
use crate::diagnostic_scope::{DiagnosticScope, DiagnosticSource};
use crate::{DiagnosticEvidenceRef, NativeRecordIdentity};
use culprit_model::{UtcInstant, coverage::UnplacedAnswer};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Set as soon as one poll of the incident hid the start of the server.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct HiddenRun {
    /// What the server hides, and the right that shows it.
    pub answer: UnplacedAnswer,
    /// The first time that the incident went on without a proof that the server had run through. `None` if each poll had
    /// one, and then the incident says no less than any other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub gap: Option<RunGap>,
}

/// Two polls that showed the same trouble, and the server may have been started again in between. By its own clock.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct RunGap {
    pub from: UtcInstant,
    pub until: UtcInstant,
}

impl HiddenRun {
    pub(super) fn of<Source>(scope: &DiagnosticScope<Source>) -> Option<Box<Self>> {
        scope.hidden_start.as_ref().map(|start| Box::new(Self { answer: start.answer.clone(), gap: None }))
    }
}

impl<Source, Signal, Report, Stages> EpisodeHistory<Source, Signal, Report, Stages> {
    /// Whether this poll can be of another run of the server than the last one that showed the trouble. False if one of
    /// its sessions was already there then. A server that says when it was started answers this itself, see
    /// [`EpisodeHistory::ended_by_new_process`].
    pub fn may_be_of_another_run(&self, scope: &DiagnosticScope<Source>) -> bool {
        scope.hidden_start.as_ref().is_some_and(|start| !start.ran_through_since(&self.last_seen_at))
    }

    /// The same incident as a poll of this scope finds it. From now on, it can name the captures of both kinds: those that
    /// say when the server was started, and those that don't.
    pub(super) fn find_in(&mut self, scope: &DiagnosticScope<Source>) {
        self.hidden_run = self.hidden_run.take().or_else(|| HiddenRun::of(scope));
    }

    /// This row of the poll shows the trouble again. It has to be asked before it becomes the last one that did. Nothing is
    /// open about a session that is still there, or about what a restart doesn't end.
    pub(super) fn goes_on_at(&mut self, scope: &DiagnosticScope<Source>, at: &UtcInstant, row: &DiagnosticEvidenceRef)
    where
        Signal: RevisionSignal,
    {
        let may_have_ended = self.signal.after_restart() == Some(AfterRestart::Over)
            && !self.signal.follows_a_session()
            && !is_of_the_same_session(&self.latest, row)
            && self.may_be_of_another_run(scope);
        if let Some(run) = &mut self.hidden_run
            && may_have_ended
            && self.last_seen_at < *at
        {
            run.gap.get_or_insert_with(|| RunGap { from: self.last_seen_at.clone(), until: at.clone() });
        }
    }

    /// Whether a request that a poll of this incident showed is of the same copy, and either that poll or the first one
    /// hid when the server was started. If both say it, their epochs decide.
    pub(super) fn is_known_in_the_run_of<Row>(&self, asked: &ActivityRequestFocus<Row>) -> bool {
        let one_hides_it = self.scope.native_epoch.is_none() || asked.epoch.is_none();
        self.hidden_run.is_some() && one_hides_it && self.scope.matches_participant_of_any_run(asked)
    }

    pub(super) fn hidden_run_is_consistent(&self) -> bool {
        (self.scope.hidden_start.is_none() || self.hidden_run.is_some())
            && self.hidden_run.as_ref().and_then(|run| run.gap.as_ref()).is_none_or(|gap| {
                self.first_seen_at <= gap.from && gap.from < gap.until && gap.until <= self.last_seen_at
            })
    }

    /// What was known about the runs of the server stays known.
    pub(super) fn hidden_run_follows(&self, next: &Self) -> bool {
        match (&self.hidden_run, &next.hidden_run) {
            (Some(before), Some(after)) => {
                before.answer == after.answer && (before.gap.is_none() || before.gap == after.gap)
            }
            (Some(_), None) => false,
            (None, _) => true,
        }
    }
}

fn is_of_the_same_session(one: &DiagnosticEvidenceRef, other: &DiagnosticEvidenceRef) -> bool {
    use NativeRecordIdentity::Activity;
    matches!((&one.native_key, &other.native_key), (Activity(one), Activity(other)) if one.session == other.session)
}

impl<Source: DiagnosticSource, Signal, Report, Stages> EpisodeHistory<Source, Signal, Report, Stages> {
    /// Whether a poll of this scope is about the same copy of the database, and one of the two hides when it was started. If
    /// both say it, their epochs decide.
    pub(super) fn follows_without_the_start(&self, scope: &DiagnosticScope<Source>) -> bool {
        (self.hidden_run.is_some() || scope.hidden_start.is_some()) && self.scope.same_records(scope)
    }
}

#[cfg(test)]
mod tests;
