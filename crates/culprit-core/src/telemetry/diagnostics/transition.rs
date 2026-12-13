use super::{
    DIAGNOSTIC_CONTROLLER_VERSION, DiagnosticEpisode, DiagnosticExecutionBinding, DiagnosticInvestigationEvent,
    DiagnosticRecoveryProof, DiagnosticReport, DiagnosticRevision, MAX_DIAGNOSTIC_INPUTS, Result, invalid, positive,
    unique_references,
};
use crate::telemetry::{SourceReadAnswer, SourceReadStageState};
use culprit_protocol::DiagnosticEvidenceRef;

/// Revision identity includes the order of the first occurrence of each receipt.
/// Ancestry also visits first, peak and capture-only proofs in their own roles.
fn required_inputs<'a>(
    episode: &'a DiagnosticEpisode,
    investigation: Option<&'a DiagnosticInvestigationEvent>,
) -> impl Iterator<Item = &'a DiagnosticEvidenceRef> {
    let stages = episode.source_reads.iter().flat_map(|stage| {
        let answer = match &stage.state {
            SourceReadStageState::Answered { answer } => Some(answer.as_ref()),
            SourceReadStageState::Pending
            | SourceReadStageState::Deferred { .. }
            | SourceReadStageState::Collecting
            | SourceReadStageState::Captured { .. }
            | SourceReadStageState::Recovered
            | SourceReadStageState::Stopped { .. } => None,
        };
        stage.focus.references().chain(answer.into_iter().flat_map(SourceReadAnswer::references))
    });
    let event = investigation.into_iter().flat_map(|event| {
        let shared_owner = match &event.intent.execution {
            DiagnosticExecutionBinding::Shared { owner } => Some(owner.as_ref()),
            DiagnosticExecutionBinding::Database | DiagnosticExecutionBinding::NativeRead { .. } => None,
        };
        event.intent.focus.references().chain(shared_owner)
    });
    std::iter::once(&episode.latest)
        .chain(stages)
        .chain(episode.signal.references())
        .chain(episode.recovery.as_ref().and_then(DiagnosticRecoveryProof::observation))
        .chain(episode.report.iter().flat_map(DiagnosticReport::references))
        .chain(event)
}

impl DiagnosticRevision {
    /// Focused readers may append other authenticated originals. Check exact
    /// membership without sorting or reconstructing the saved digest inputs.
    pub(super) fn inputs_are_valid(&self) -> bool {
        self.inputs.len() <= MAX_DIAGNOSTIC_INPUTS
            && unique_references(&self.inputs)
            && required_inputs(&self.episode, self.investigation.as_deref())
                .all(|reference| self.inputs.contains(reference))
    }

    /// Native state transitions preserve the compact owner-event reference. Only with_investigation can change it.
    pub fn between(before: Option<&DiagnosticEpisode>, next: DiagnosticEpisode, at: &str) -> Result<Option<Self>> {
        if before.and_then(|episode| episode.investigation_event.as_ref()) != next.investigation_event.as_ref() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Self::transition(before, next, None, at)
    }

    /// Install exact immutable owner provenance independently of native lifecycle and analysis status.
    /// An unchanged event/state emits nothing; a different attempt remains history even at the same status.
    pub fn with_investigation(
        before: &DiagnosticEpisode,
        mut next: DiagnosticEpisode,
        event: DiagnosticInvestigationEvent,
        at: &str,
    ) -> Result<Option<Self>> {
        if !event.matches_episode(before) || !event.matches_episode(&next) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let key = event.key()?;
        let changed = before.investigation_event.as_ref() != Some(&key);
        next.investigation_event = Some(key);
        let investigation = changed.then(|| Box::new(event));
        Self::transition(Some(before), next, investigation, at)
    }

    fn transition(
        before: Option<&DiagnosticEpisode>,
        mut next: DiagnosticEpisode,
        investigation: Option<Box<DiagnosticInvestigationEvent>>,
        at: &str,
    ) -> Result<Option<Self>> {
        if let Some(before) = before
            && (!before.is_valid()
                || before.id != next.id
                || before.first != next.first
                || before.signal != next.signal
                || !before.accepts_source_read_transition(&next))
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        if before == Some(&next) {
            return Ok(None);
        }
        if let Some(before) = before {
            next.revision = positive(&before.revision)
                .and_then(|revision| revision.checked_add(1))
                .ok_or_else(|| culprit_model::locate_error!(invalid()))?
                .to_string();
        }
        let mut inputs = Vec::new();
        for reference in required_inputs(&next, investigation.as_deref()) {
            if inputs.contains(reference) {
                continue;
            }
            if inputs.len() == MAX_DIAGNOSTIC_INPUTS {
                return Err(culprit_model::locate_error!(invalid()));
            }
            inputs.push(reference.clone());
        }
        let mut revision = Self {
            id: String::new(),
            controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
            episode: next,
            previous_revision: before.map(|episode| episode.revision.clone()),
            inputs,
            analyzed_at: at.into(),
            investigation,
        };
        revision.id = revision.expected_id()?;
        if !revision.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(Some(revision))
    }
}
