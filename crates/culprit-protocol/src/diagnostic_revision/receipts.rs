//! One walk checks every original, including first, peak and capture-only proofs.
//! The digest has its own stable input order, independent of the ancestry presentation order.
use super::{DiagnosticInvestigationEvent, DiagnosticInvestigationOutcome, FocusIntent, RevisionEpisode};
use crate::source_read::SourceReadStageState;
use crate::{
    DiagnosticAncestryReference, DiagnosticAncestryRole as Role, DiagnosticAncestryTarget as Target,
    DiagnosticCaptureRef, DiagnosticEvidenceRef, MAX_DIAGNOSTIC_ANCESTRY_LINKS,
    custody::original_receipts::OriginalReceipts, invalid_page,
};
use culprit_model::{Result, error_detail::DeliveryProblem};
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Original {
    Record(usize),
    Capture(usize),
}

/// Relative order in diagnostic-revision-v1. The declared order within a group is significant.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum InputGroup {
    Latest,
    SourceReads,
    Signal,
    Recovery,
    Report,
    Investigation,
}

/// The native type chooses the rows. The protocol assigns their roles and wire order.
pub trait DiagnosticReferences {
    fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef>;
}

#[derive(Default)]
pub struct RevisionEvidence<'a> {
    originals: OriginalReceipts<'a>,
    seen: BTreeSet<(Role, Original)>,
    links: Vec<DiagnosticAncestryReference<'a>>,
    required: Vec<(InputGroup, usize, &'a DiagnosticEvidenceRef)>,
}

impl<'a> RevisionEvidence<'a> {
    /// Checkpoint retention and immutable revisions use the same inventory of original evidence.
    pub fn visit_episode<E: RevisionEpisode>(
        &mut self,
        episode: &'a E,
        event: Option<&'a DiagnosticInvestigationEvent<E::Intent>>,
    ) -> Result<()> {
        let history = episode.history();
        self.related(Role::FirstObservation, &history.first)?;
        self.input(Role::LatestObservation, &history.latest)?;
        if let Some(peak) = &history.peak {
            self.related(Role::PeakObservation, peak)?;
        }
        self.inputs(Role::SignalEvidence, &history.signal)?;
        if let Some(report) = &history.report {
            self.inputs(Role::ReportedEvidence, report)?;
        }
        let answers = history.answers.iter().map(|answer| &answer.capture);
        for capture in answers.chain(&history.earlier_texts).chain(&history.query_history) {
            self.capture(Role::SourceResult, capture)?;
        }
        for stage in history.source_reads.iter() {
            self.inputs(Role::SourceBasis, &stage.focus)?;
            if let Some(result) = stage.result() {
                self.capture(Role::SourceResult, result)?;
            }
            if let SourceReadStageState::Answered { answer } = &stage.state {
                self.inputs(Role::AnswerEvidence, answer.as_ref())?;
            }
        }
        if let Some(proof) = &history.recovery {
            self.capture(Role::Recovery, proof.capture())?;
            for reference in proof.observation().into_iter().chain(proof.compared_with()) {
                self.input(Role::Recovery, reference)?;
            }
        }
        if let Some(event) = event {
            self.inputs(Role::Investigation, event.intent.as_ref())?;
            if let Some(owner) = event.intent.shared_owner() {
                self.input(Role::SharedExecutionOwner, owner)?;
            }
            if let DiagnosticInvestigationOutcome::Captured { capture, .. } = &event.outcome {
                self.capture(Role::Investigation, capture)?;
            }
        }
        Ok(())
    }

    fn inputs(&mut self, role: Role, source: &'a impl DiagnosticReferences) -> Result<()> {
        for reference in source.references() {
            self.input(role, reference)?;
        }
        Ok(())
    }

    /// Reopen a standalone episode using exactly its recorded roles. It does not
    /// claim a sealed revision's supplemental inputs or investigation event.
    pub fn episode_links(episode: &'a impl crate::CheckpointEpisode) -> Result<Vec<DiagnosticAncestryReference<'a>>> {
        let mut walk = Self::default();
        episode.visit_checkpoint_originals(&mut walk)?;
        Ok(walk.links)
    }

    /// The checkpoint input constrains the original capture without adding an ancestry link
    /// or requiring unchanged episodes to name the latest collection.
    pub(crate) fn for_checkpoint(input: &'a DiagnosticCaptureRef) -> Option<Self> {
        let mut receipts = Self::default();
        receipts.originals.capture(input)?;
        Some(receipts)
    }

    pub(super) fn from_inputs(inputs: &'a [DiagnosticEvidenceRef]) -> Result<Self> {
        let mut walk = Self::default();
        for (index, reference) in inputs.iter().enumerate() {
            if walk.record(Role::Input, reference)? != index {
                return Err(DeliveryProblem::Integrity.error());
            }
        }
        Ok(walk)
    }

    /// Distinct original positions consume the input budget. Conflicting references
    /// are rejected even when the roster would otherwise fit.
    pub fn within_input_budget(references: impl IntoIterator<Item = &'a DiagnosticEvidenceRef>) -> Result<bool> {
        let mut originals = OriginalReceipts::default();
        for reference in references {
            let position = originals.record(reference).ok_or_else(|| culprit_model::locate_error!(invalid_page()))?;
            if position >= crate::MAX_DIAGNOSTIC_INPUTS {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// A mandatory original belongs to the revision digest and the ancestry graph.
    pub fn input(&mut self, role: Role, reference: &'a DiagnosticEvidenceRef) -> Result<()> {
        let group = match role {
            Role::LatestObservation => InputGroup::Latest,
            Role::SourceBasis | Role::AnswerEvidence => InputGroup::SourceReads,
            Role::SignalEvidence => InputGroup::Signal,
            Role::Recovery => InputGroup::Recovery,
            Role::ReportedEvidence => InputGroup::Report,
            Role::Investigation | Role::SharedExecutionOwner => InputGroup::Investigation,
            _ => return Err(DeliveryProblem::Integrity.error()),
        };
        let index = self.record(role, reference)?;
        self.required.push((group, index, reference));
        Ok(())
    }

    /// Earlier observations can participate in history independently of the current inputs.
    pub fn related(&mut self, role: Role, reference: &'a DiagnosticEvidenceRef) -> Result<()> {
        if !matches!(role, Role::FirstObservation | Role::PeakObservation | Role::Recovery) {
            return Err(DeliveryProblem::Integrity.error());
        }
        self.record(role, reference).map(|_| ())
    }

    fn record(&mut self, role: Role, reference: &'a DiagnosticEvidenceRef) -> Result<usize> {
        let index = self.originals.record(reference).ok_or_else(|| DeliveryProblem::Integrity.error())?;
        self.link(role, Original::Record(index), Target::Record(reference))?;
        Ok(index)
    }

    pub fn capture(&mut self, role: Role, capture: &'a DiagnosticCaptureRef) -> Result<()> {
        let index = self.originals.capture(capture).ok_or_else(|| DeliveryProblem::Integrity.error())?;
        self.link(role, Original::Capture(index), Target::Capture(capture))
    }

    fn link(&mut self, role: Role, original: Original, target: Target<'a>) -> Result<()> {
        if self.seen.insert((role, original)) {
            if self.links.len() >= MAX_DIAGNOSTIC_ANCESTRY_LINKS {
                return Err(DeliveryProblem::Capacity.error());
            }
            self.links.push(DiagnosticAncestryReference { role, target });
        }
        Ok(())
    }

    /// Supplemental authenticated inputs are permitted. Their saved order is never repaired.
    pub(super) fn verified_links(self) -> Result<Vec<DiagnosticAncestryReference<'a>>> {
        if !self.required.iter().all(|(_, index, _)| self.seen.contains(&(Role::Input, Original::Record(*index)))) {
            return Err(DeliveryProblem::Integrity.error());
        }
        Ok(self.links)
    }

    pub(super) fn into_inputs(mut self, limit: usize) -> Result<Vec<DiagnosticEvidenceRef>> {
        self.required.sort_by_key(|(group, _, _)| *group);
        let mut emitted = BTreeSet::new();
        let mut inputs = Vec::new();
        for (_, index, reference) in self.required {
            if emitted.insert(index) {
                if inputs.len() == limit {
                    return Err(invalid_page());
                }
                inputs.push(reference.clone());
            }
        }
        Ok(inputs)
    }
}
