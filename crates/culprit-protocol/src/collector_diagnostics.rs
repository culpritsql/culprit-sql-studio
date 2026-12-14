//! The same diagnostic update crosses the analysis boundary and the durable commit journal.
use crate::{DiagnosticCaptureRef, DiagnosticCheckpoint, diagnostic_revision::DiagnosticRevision};
use serde::{Deserialize, Serialize};

mod transition;
pub use transition::{CheckedTransition, UpdateViolation};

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
