//! Bind original evidence roles once for both immutable diagnostic revisions and warehouse ancestry.
use crate::telemetry::{
    DiagnosticEpisode, DiagnosticInvestigationEvent, DiagnosticInvestigationIntent, DiagnosticInvestigationOutcome,
    DiagnosticRecoveryProof, MAX_DIAGNOSTIC_INPUTS, SourceReadStageState,
};
use culprit_model::Result;
use culprit_protocol::{
    DiagnosticAncestryRole as Role,
    diagnostic_revision::{HistoryOf, RevisionEpisode, RevisionEvidence},
};

impl RevisionEpisode for DiagnosticEpisode {
    type Intent = DiagnosticInvestigationIntent;
    const MAX_INPUTS: usize = MAX_DIAGNOSTIC_INPUTS;

    fn is_valid(&self) -> bool {
        Self::is_valid(self)
    }

    type Source = crate::telemetry::DiagnosticSourceKind;
    type Signal = crate::telemetry::DiagnosticSignal;

    type Report = crate::telemetry::DiagnosticReport;
    type Stages = crate::telemetry::SourceReadStages;

    fn history(&self) -> &HistoryOf<Self> {
        &self.0
    }

    fn history_mut(&mut self) -> &mut HistoryOf<Self> {
        &mut self.0
    }

    fn accepts_read_transition(&self, next: &Self) -> bool {
        self.accepts_source_read_transition(next)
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
            if let Some(owner) = &event.intent.shared_owner {
                walk.input(Role::SharedExecutionOwner, owner)?;
            }
            if let DiagnosticInvestigationOutcome::Captured { capture } = &event.outcome {
                walk.capture(Role::Investigation, capture)?;
            }
        }
        Ok(())
    }
}
