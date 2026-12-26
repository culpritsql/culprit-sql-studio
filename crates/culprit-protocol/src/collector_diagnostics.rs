//! The same diagnostic update crosses the analysis boundary and the durable commit journal.
use crate::{DiagnosticCaptureRef, DiagnosticCheckpoint, diagnostic_revision::DiagnosticRevision};
use serde::{Deserialize, Serialize};

mod transition;
pub use transition::{CheckedTransition, UpdateViolation, forget_oldest};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticUpdate<Episode, Intent> {
    pub step_id: String,
    pub analyzed_at: culprit_model::UtcInstant,
    pub revisions: Vec<DiagnosticRevision<Episode, Intent>>,
    /// Transaction replay data, authenticated against original revision bodies before proposal.
    pub historical_episodes: Vec<Episode>,
    pub checkpoint: DiagnosticCheckpoint<Episode>,
}

/// Work selected by an authenticated native observation. The queue opens no database connection.
#[derive(Clone, Copy)]
pub enum RetainedRoute<'a> {
    VerifyParents,
    PairedActivity(&'a DiagnosticCaptureRef),
    AttachContext(&'a crate::DiagnosticEvidenceRef),
    QualifyQuestions,
}

/// A question can need every row of a poll, and not only the row that it is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WholePoll {
    /// The one that opened the incident, because the question is about everybody in it.
    First,
    /// The one that saw it last, because the question also names the others who wait.
    Latest,
}

/// Evidence pairing required to plan or verify a focused investigation without hardcoding an engine's recipe names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairedFocusRequirement<'a> {
    /// A population question anchored to the trigger's original Activity capture (`episode.first`).
    OriginalPopulation { activity_evidence: &'a crate::DiagnosticEvidenceRef },
    /// A paired-original question anchored to a primary observation plus its parent Activity capture.
    PairedOriginal { primary: &'a crate::DiagnosticEvidenceRef, activity_parent: &'a crate::DiagnosticEvidenceRef },
    /// A second-stage focused followup anchored to a prior focused observation whose capture names its original Activity participant.
    FocusedFollowup { observation: &'a crate::DiagnosticEvidenceRef },
}
