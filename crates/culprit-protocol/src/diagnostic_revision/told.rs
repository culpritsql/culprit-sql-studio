//! What a reader has of an incident.
//!
//! The journal keeps every step, because a restart needs it. Only a step that says something new is published, so the
//! numbers that a reader sees have gaps, and each of them names the one before it. The next step is compared with the
//! state that the one before left, never with a list of steps that don't count. That works because a state that says the
//! same as another one says it in both directions and over any number of steps.
use super::{
    DiagnosticInvestigationEvent, DiagnosticInvestigationOutcome, EpisodeHistory, EpisodeRevision, FocusIntent,
    HiddenRun,
};
use crate::{
    SourceWorkState,
    blocking::SeenQueue,
    collector_fleet::DiagnosticAnalysisIssue,
    source_read::{ReadFocus, SourceReadStages},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[cfg(test)]
mod tests;

/// Belongs to the incident, so whoever restores the incident decides the same about its next step.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct Told {
    /// The newest revision that says something new.
    pub revision: EpisodeRevision,
    /// The one that did so before it. None for the first one.
    pub previous: Option<EpisodeRevision>,
    /// Why a question has no answer whose standing the incident itself doesn't have. A question about everybody in a
    /// poll is asked beside the general one, for example.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub beside: Option<DiagnosticAnalysisIssue>,
}

impl Told {
    /// The first revision of an incident is always news.
    pub(super) fn first() -> Self {
        Self { revision: EpisodeRevision::FIRST, previous: None, beside: None }
    }

    pub(super) fn is_valid(&self, newest: EpisodeRevision) -> bool {
        self.revision <= newest
            && match self.previous {
                Some(previous) => previous < self.revision,
                None => self.revision == EpisodeRevision::FIRST,
            }
    }
}

impl<Source, Signal, Report, Stages> EpisodeHistory<Source, Signal, Report, Stages> {
    /// Whether this revision tells a reader something that the one before it didn't. Only such a revision is published.
    pub fn is_news(&self) -> bool {
        self.told.revision == self.revision
    }

    /// The published revision before this one. None for the first one.
    pub fn told_before(&self) -> Option<EpisodeRevision> {
        if self.is_news() { self.told.previous } else { Some(self.told.revision) }
    }
}

/// What the event of a step says beside the state that it leaves.
struct Said {
    beside: Option<DiagnosticAnalysisIssue>,
    is_news: bool,
}

impl<Source, Signal, Report, Focus, Answer> EpisodeHistory<Source, Signal, Report, SourceReadStages<Focus, Answer>>
where
    Source: PartialEq,
    Signal: PartialEq,
    Report: PartialEq,
    Focus: ReadFocus<Answer>,
    Answer: PartialEq,
{
    /// Makes this state the next revision after `before`, with what a reader has by then. False after the last number.
    pub fn come_after<Intent: FocusIntent>(
        &mut self,
        before: &Self,
        event: Option<&DiagnosticInvestigationEvent<Intent>>,
    ) -> bool {
        let Some(revision) = before.revision.checked_next() else { return false };
        self.revision = revision;
        self.told = before.told_after(self, event);
        true
    }

    /// What a reader has after the step from this state to the next one.
    pub(super) fn told_after<Intent: FocusIntent>(
        &self,
        next: &Self,
        event: Option<&DiagnosticInvestigationEvent<Intent>>,
    ) -> Told {
        let Said { beside, is_news } = self.said_by(next, event);
        if is_news || !self.says_the_same(next) {
            Told { revision: next.revision, previous: Some(self.told.revision), beside }
        } else {
            Told { beside, ..self.told.clone() }
        }
    }

    /// That a question runs, or that its answer is here, is no news. What the answer says comes with the step that has
    /// read it, except for what only the event says.
    fn said_by<Intent: FocusIntent>(&self, next: &Self, event: Option<&DiagnosticInvestigationEvent<Intent>>) -> Said {
        use DiagnosticInvestigationOutcome::{Admitted, Captured, Refused, Stopped};
        let known = &self.told.beside;
        let Some(event) = event else { return Said { beside: known.clone(), is_news: false } };
        // Something may still run on the server.
        let is_unconfirmed = event.source_work == SourceWorkState::Unconfirmed;
        match &event.outcome {
            Admitted => Said { beside: known.clone(), is_news: is_unconfirmed },
            Captured { found, .. } => {
                Said { beside: None, is_news: is_unconfirmed || event.intent.finding(*found).is_some() }
            }
            Stopped { issue } | Refused { issue } => {
                let repeats = next.gives_as_reason(issue) || known.as_ref().is_some_and(|known| issue.repeats(known));
                let beside = if repeats { known.clone() } else { Some(issue.clone()) };
                Said { beside, is_news: is_unconfirmed || !repeats }
            }
        }
    }

    fn gives_as_reason(&self, issue: &DiagnosticAnalysisIssue) -> bool {
        let of_questions = self.source_reads.iter().filter_map(|stage| stage.reason());
        self.issue.iter().chain(of_questions).any(|reason| issue.repeats(reason))
    }

    /// Whether a reader learns nothing from the next state. A new field has to be decided here.
    fn says_the_same(&self, next: &Self) -> bool {
        let Self {
            id,
            scope,
            signal,
            // The number of the step, and what this decides.
            revision: _,
            told: _,
            lifecycle,
            analysis,
            report,
            source_reads,
            issue,
            first_seen_at,
            last_seen_at,
            first,
            peak,
            latest,
            recovery,
            recurrence,
            queue,
            whole_hour,
            answers,
            earlier_texts,
            recorded_run,
            has_every_text,
            can_be_named_later,
            goes_on_in,
            moments,
            not_followed,
            unseen_end,
            earlier,
            hidden_run,
            query_history,
            counted_around,
            // It only names the event, and `said_by` reads the event itself.
            investigation_event: _,
        } = self;
        let general_question = if analysis.has_no_answer_yet() && next.analysis.has_no_answer_yet() {
            DiagnosticAnalysisIssue::leave_the_same_open(issue.as_ref(), next.issue.as_ref())
        } else {
            (analysis, issue) == (&next.analysis, &next.issue)
        };
        // The rest of it only recognizes the queue in the next poll.
        let known_head = |queue: &Option<SeenQueue>| queue.as_ref().and_then(|queue| queue.head.clone());
        // Without a gap, each poll proved that the server had run through, and that's what everybody takes for granted.
        let run_gap = |run: &Option<Box<HiddenRun>>| run.as_ref().and_then(|run| run.gap.clone());
        general_question
            && run_gap(hidden_run) == run_gap(&next.hidden_run)
            && known_head(queue) == known_head(&next.queue)
            && source_reads.say_the_same(&next.source_reads)
            && (id, scope, signal, lifecycle, report)
                == (&next.id, &next.scope, &next.signal, &next.lifecycle, &next.report)
            && (first_seen_at, last_seen_at, first, peak, latest)
                == (&next.first_seen_at, &next.last_seen_at, &next.first, &next.peak, &next.latest)
            && (recovery, recurrence, whole_hour, moments)
                == (&next.recovery, &next.recurrence, &next.whole_hour, &next.moments)
            && (answers, earlier_texts) == (&next.answers, &next.earlier_texts)
            && (query_history, counted_around) == (&next.query_history, &next.counted_around)
            && recorded_run == &next.recorded_run
            && (has_every_text, can_be_named_later) == (&next.has_every_text, &next.can_be_named_later)
            && (goes_on_in, not_followed, unseen_end, earlier)
                == (&next.goes_on_in, &next.not_followed, &next.unseen_end, &next.earlier)
    }
}
