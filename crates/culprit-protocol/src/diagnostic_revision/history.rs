//! The original evidence and its native clock survive acquisition, journal writes and reopened revisions.
use super::{DiagnosticRevision, RevisionEpisode, RevisionEvent};
use crate::{DiagnosticEvidenceRef, DiagnosticLifecycle, DiagnosticRecoveryProof, diagnostic_scope::DiagnosticScope};
use culprit_model::ObservationBounds;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransitionViolation {
    PreviousRevision,
    EpisodeId,
    FirstObservation,
    Scope,
    Signal,
    FirstSeen,
    LastSeen,
    Recovery,
    SourceRead,
    Investigation,
}

pub struct EpisodeHistory<'a, Source, Signal> {
    pub id: &'a str,
    pub scope: &'a DiagnosticScope<Source>,
    pub signal: &'a Signal,
    pub first_seen_at: &'a str,
    pub last_seen_at: &'a str,
    pub first: &'a DiagnosticEvidenceRef,
    pub latest: &'a DiagnosticEvidenceRef,
    pub lifecycle: DiagnosticLifecycle,
    pub recovery: Option<&'a DiagnosticRecoveryProof>,
}

impl<Source: PartialEq, Signal: PartialEq> EpisodeHistory<'_, Source, Signal> {
    /// Historical candidates can arrive out of order. Every version must name the same original observation.
    pub fn check_origin(&self, next: &Self) -> Result<(), TransitionViolation> {
        if self.id != next.id {
            return Err(TransitionViolation::EpisodeId);
        }
        if self.first != next.first {
            return Err(TransitionViolation::FirstObservation);
        }
        if self.scope != next.scope {
            return Err(TransitionViolation::Scope);
        }
        if self.signal != next.signal {
            return Err(TransitionViolation::Signal);
        }
        if self.first_seen_at != next.first_seen_at {
            return Err(TransitionViolation::FirstSeen);
        }
        Ok(())
    }

    fn check_successor(&self, next: &Self) -> Result<(), TransitionViolation> {
        self.check_origin(next)?;
        if ObservationBounds::new(self.last_seen_at, next.last_seen_at).is_none()
            || self.latest == next.latest && self.last_seen_at != next.last_seen_at
        {
            return Err(TransitionViolation::LastSeen);
        }
        // Later analysis can settle a pending question. A recurrence needs its own opening receipt.
        if self.lifecycle == DiagnosticLifecycle::Resolved
            && (next.lifecycle != DiagnosticLifecycle::Resolved
                || self.recovery != next.recovery
                || self.latest != next.latest)
        {
            return Err(TransitionViolation::Recovery);
        }
        Ok(())
    }
}

impl<Episode: RevisionEpisode<Event>, Event: RevisionEvent<Episode>> DiagnosticRevision<Episode, Event> {
    /// Verify the join after each immutable revision has been authenticated independently.
    pub fn check_predecessor(&self, before: Option<&Episode>) -> Result<(), TransitionViolation> {
        if self.previous_revision.as_deref() != before.map(Episode::revision) {
            return Err(TransitionViolation::PreviousRevision);
        }
        if let Some(before) = before {
            before.history().check_successor(&self.episode.history())?;
            if !before.accepts_read_transition(&self.episode) {
                return Err(TransitionViolation::SourceRead);
            }
        }
        let event_changed = before.and_then(Episode::event_key) != self.episode.event_key();
        if event_changed != self.investigation.is_some()
            || self
                .investigation
                .as_ref()
                .is_some_and(|event| before.is_none_or(|episode| !event.matches_episode(episode)))
        {
            return Err(TransitionViolation::Investigation);
        }
        Ok(())
    }
}
