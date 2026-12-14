//! The original evidence and its native clock survive acquisition, journal writes and reopened revisions.
use super::{DiagnosticRevision, FocusIntent, RevisionEpisode};
use crate::{
    DiagnosticEvidenceRef, DiagnosticLifecycle, DiagnosticRecoveryProof, activity::ActivityRequestFocus,
    diagnostic_scope::DiagnosticScope,
};
use crate::{
    NativeRecordIdentity, capture_digest,
    diagnostic_scope::DiagnosticSource,
    replication_pressure::{ReplicationMeasurement, ReplicationPressureTrigger},
};
use culprit_model::{ObservationBounds, valid_digest};
use serde::Serialize;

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
    pub revision: super::EpisodeRevision,
    pub event_key: Option<&'a str>,
    pub scope: &'a DiagnosticScope<Source>,
    pub signal: &'a Signal,
    pub first_seen_at: &'a culprit_model::UtcInstant,
    pub last_seen_at: &'a culprit_model::UtcInstant,
    pub first: &'a DiagnosticEvidenceRef,
    pub latest: &'a DiagnosticEvidenceRef,
    pub peak: Option<&'a DiagnosticEvidenceRef>,
    pub lifecycle: DiagnosticLifecycle,
    pub analysis: crate::DiagnosticAnalysisStatus,
    pub issue: Option<&'a crate::collector_fleet::DiagnosticAnalysisIssue>,
    pub report: Option<&'a DiagnosticEvidenceRef>,
    pub recovery: Option<&'a DiagnosticRecoveryProof>,
}

/// Native owners select the evidence that can settle their signal. The protocol enforces its clock and custody.
pub enum RecoveryBasis<'a, Gauge> {
    PointOnly,
    Population,
    Participant,
    Subject(&'a NativeRecordIdentity),
    Replication(&'a ReplicationPressureTrigger<Gauge>),
}

pub fn episode_id<Source: DiagnosticSource>(
    scope: &DiagnosticScope<Source>,
    signal: &impl Serialize,
    evidence: &DiagnosticEvidenceRef,
) -> culprit_model::Result<String> {
    capture_digest(&("diagnostic-episode-v1", scope.key()?, signal, evidence.key()?))
}

impl<Source: DiagnosticSource, Signal: Serialize> EpisodeHistory<'_, Source, Signal> {
    /// A focused point can have a separate result receipt. Its parent still belongs to the opening population.
    pub fn validates_observations(
        &self,
        origin: &DiagnosticEvidenceRef,
        matches_signal: impl Fn(&DiagnosticEvidenceRef) -> bool,
    ) -> bool {
        valid_digest(self.id)
            && self.event_key.is_none_or(valid_digest)
            && self.first_seen_at.datetime() <= self.last_seen_at.datetime()
            && (self.first != self.latest || self.first_seen_at == self.last_seen_at)
            && self.scope.receipt_scope_id().is_ok_and(|id| id == origin.source_scope_id)
            && episode_id(self.scope, self.signal, self.first).is_ok_and(|expected| expected == self.id)
            && matches_signal(self.first)
            && [Some(self.latest), self.peak].into_iter().flatten().all(|other| {
                other.source_scope_id == self.first.source_scope_id && other.is_valid() && matches_signal(other)
            })
    }
}

impl<Source, Signal> EpisodeHistory<'_, Source, Signal> {
    /// The caller checks the participant and authenticates the original row separately.
    /// A later revision may have displaced an intermediate observation from the header.
    pub fn matches_request_source<Row>(&self, focus: &ActivityRequestFocus<Row>) -> bool {
        self.scope.matches_participant(focus)
            && self.first.source_scope_id == focus.parent.source_scope_id
            && self.matches_activity_receipt(&focus.parent, &focus.original_observed_at)
    }

    fn matches_activity_receipt(&self, parent: &DiagnosticEvidenceRef, observed_at: &str) -> bool {
        let Ok(at) = culprit_model::parse_utc_instant(observed_at) else { return false };
        let first = self.first_seen_at.datetime();
        let last = self.last_seen_at.datetime();
        (first..=last).contains(&at)
            && (self.first.capture != parent.capture || self.first == parent && at == first)
            && (self.latest.capture != parent.capture || self.latest == parent && at == last)
            && self.peak.is_none_or(|peak| peak.capture != parent.capture || peak == parent)
    }

    pub fn is_single_point(&self, evidence: &DiagnosticEvidenceRef, at: &str) -> bool {
        self.first == evidence
            && self.latest == evidence
            && self.peak.is_none()
            && self.first_seen_at == at
            && self.last_seen_at == at
            && self.lifecycle == DiagnosticLifecycle::Uncertain
            && self.recovery.is_none()
    }

    pub fn recovery_is_consistent<Gauge: ReplicationMeasurement>(&self, basis: RecoveryBasis<'_, Gauge>) -> bool {
        match (self.lifecycle, self.recovery) {
            (DiagnosticLifecycle::Resolved, Some(proof)) => self.accepts_recovery(basis, proof),
            (DiagnosticLifecycle::Active | DiagnosticLifecycle::Uncertain, None) => true,
            _ => false,
        }
    }

    /// The original, most recent and peak captures are positive evidence. None can double as recovery.
    pub fn accepts_recovery<Gauge: ReplicationMeasurement>(
        &self,
        basis: RecoveryBasis<'_, Gauge>,
        proof: &DiagnosticRecoveryProof,
    ) -> bool {
        if !self.scope.partition.is_qualified()
            || !proof.qualifies(self.first)
            || proof.capture().capture == self.latest.capture
            || self.peak.is_some_and(|peak| proof.capture().capture == peak.capture)
        {
            return false;
        }
        let has_epoch = self.scope.native_epoch.is_some();
        match (basis, proof) {
            (
                RecoveryBasis::Subject(subject),
                DiagnosticRecoveryProof::ObservedHealthySubject { observation, observed_at, .. },
            ) => subject == &observation.native_key && ObservationBounds::new(self.last_seen_at, observed_at).is_some(),
            (
                RecoveryBasis::Replication(trigger),
                DiagnosticRecoveryProof::ReplicationGaugeReturned { point, observed_at, .. },
            ) => {
                has_epoch
                    && ObservationBounds::new(self.last_seen_at, observed_at).is_some()
                    && trigger.accepts_recovery(point)
            }
            (RecoveryBasis::Population | RecoveryBasis::Participant, DiagnosticRecoveryProof::CompleteScope { .. })
            | (RecoveryBasis::Participant, DiagnosticRecoveryProof::FocusedParticipantGone { .. }) => has_epoch,
            _ => false,
        }
    }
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
        if self.last_seen_at.datetime() > next.last_seen_at.datetime()
            || self.latest == next.latest && self.last_seen_at != next.last_seen_at
        {
            return Err(TransitionViolation::LastSeen);
        }
        // Later analysis can settle a pending question. A recurrence needs its own opening receipt.
        if self.lifecycle == DiagnosticLifecycle::Resolved
            && (next.lifecycle != DiagnosticLifecycle::Resolved
                || self.recovery != next.recovery
                || self.latest != next.latest
                || self.peak != next.peak)
        {
            return Err(TransitionViolation::Recovery);
        }
        Ok(())
    }
}

impl<Episode: RevisionEpisode<Intent = Intent>, Intent: FocusIntent<Episode = Episode>>
    DiagnosticRevision<Episode, Intent>
{
    /// Verify the join after each immutable revision has been authenticated independently.
    pub fn check_predecessor(&self, before: Option<&Episode>) -> Result<(), TransitionViolation> {
        let prior = before.map(Episode::history);
        let current = self.episode.history();
        if self.previous_revision != prior.as_ref().map(|history| history.revision) {
            return Err(TransitionViolation::PreviousRevision);
        }
        if let Some((before, previous)) = before.zip(prior.as_ref()) {
            previous.check_successor(&current)?;
            if !before.accepts_read_transition(&self.episode) {
                return Err(TransitionViolation::SourceRead);
            }
        }
        let event_changed = prior.and_then(|history| history.event_key) != current.event_key;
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
