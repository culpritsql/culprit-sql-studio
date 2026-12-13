//! Bind original evidence roles once for both immutable diagnostic revisions and warehouse ancestry.
use crate::telemetry::{
    DIAGNOSTIC_CONTROLLER_VERSION, DiagnosticEpisode, DiagnosticExecutionBinding, DiagnosticInvestigationEvent,
    DiagnosticInvestigationOutcome, DiagnosticRecoveryProof, MAX_DIAGNOSTIC_INPUTS, SourceReadStageState,
};
use culprit_model::Result;
use culprit_protocol::{
    DiagnosticAncestryRole as Role,
    diagnostic_revision::{EpisodeHistory, RevisionEpisode, RevisionEvent, RevisionEvidence},
};

impl RevisionEvent<DiagnosticEpisode> for DiagnosticInvestigationEvent {
    fn matches_episode(&self, episode: &DiagnosticEpisode) -> bool {
        Self::matches_episode(self, episode)
    }

    fn key(&self) -> Result<String> {
        Self::key(self)
    }
}

impl RevisionEpisode<DiagnosticInvestigationEvent> for DiagnosticEpisode {
    const CONTROLLER_VERSION: u32 = DIAGNOSTIC_CONTROLLER_VERSION;
    const MAX_INPUTS: usize = MAX_DIAGNOSTIC_INPUTS;

    fn is_valid(&self) -> bool {
        Self::is_valid(self)
    }

    type Source = crate::telemetry::DiagnosticSourceKind;
    type Signal = crate::telemetry::DiagnosticSignal;

    fn history(&self) -> EpisodeHistory<'_, Self::Source, Self::Signal> {
        EpisodeHistory {
            id: &self.id,
            scope: &self.scope,
            signal: &self.signal,
            first_seen_at: &self.first_seen_at,
            last_seen_at: &self.last_seen_at,
            first: &self.first,
            latest: &self.latest,
            lifecycle: self.lifecycle,
            recovery: self.recovery.as_ref(),
        }
    }

    fn signal_key(&self) -> Result<String> {
        self.signal.key()
    }

    fn accepts_read_transition(&self, next: &Self) -> bool {
        self.accepts_source_read_transition(next)
    }

    fn revision(&self) -> &str {
        &self.revision
    }

    fn advance_to(&mut self, revision: u64) {
        self.revision = revision.to_string();
    }

    fn event_key(&self) -> Option<&str> {
        self.investigation_event.as_deref()
    }

    fn install_event(&mut self, key: String) {
        self.investigation_event = Some(key);
    }

    fn visit_originals<'a>(
        &'a self,
        event: Option<&'a DiagnosticInvestigationEvent>,
        walk: &mut RevisionEvidence<'a>,
    ) -> Result<()> {
        walk.related(Role::FirstObservation, &self.first)?;
        walk.input(Role::LatestObservation, &self.latest)?;
        if let Some(peak) = &self.peak {
            walk.related(Role::PeakObservation, peak)?;
        }
        for reference in self.signal.references() {
            walk.input(Role::SignalEvidence, reference)?;
        }
        if let Some(report) = &self.report {
            for reference in report.references() {
                walk.input(Role::ReportedEvidence, reference)?;
            }
        }
        for stage in self.source_reads.iter() {
            for reference in stage.focus.references() {
                walk.input(Role::SourceBasis, reference)?;
            }
            if let Some(result) = stage.result() {
                walk.capture(Role::SourceResult, result)?;
            }
            if let SourceReadStageState::Answered { answer } = &stage.state {
                for reference in answer.references() {
                    walk.input(Role::AnswerEvidence, reference)?;
                }
            }
        }
        if let Some(proof) = &self.recovery {
            walk.capture(Role::Recovery, proof.capture())?;
            if let Some(reference) = proof.observation() {
                walk.input(Role::Recovery, reference)?;
            }
            if let DiagnosticRecoveryProof::FocusedParticipantGone { parent, .. } = proof {
                walk.related(Role::Recovery, parent)?;
            }
        }
        if let Some(event) = event {
            for reference in event.intent.focus.references() {
                walk.input(Role::Investigation, reference)?;
            }
            if let DiagnosticExecutionBinding::Shared { owner } = &event.intent.execution {
                walk.input(Role::SharedExecutionOwner, owner)?;
            }
            if let DiagnosticInvestigationOutcome::Captured { capture } = &event.outcome {
                walk.capture(Role::Investigation, capture)?;
            }
        }
        Ok(())
    }
}
