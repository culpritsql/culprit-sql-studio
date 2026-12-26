//! The same diagnostic update crosses the analysis boundary and the durable commit journal.
use crate::{DiagnosticCheckpoint, diagnostic_revision::DiagnosticRevision};
use serde::{Deserialize, Serialize};

mod leaving_out;
mod transition;
pub(crate) use transition::may_go;
pub use transition::{CheckedTransition, IncidentViolation, UpdateViolation, forget_oldest, touched_by};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticUpdate<Episode, Intent> {
    pub step_id: String,
    pub analyzed_at: culprit_model::UtcInstant,
    /// Of the new incidents, the worst come first. If there isn't room for all of them, the last ones have to wait.
    pub revisions: Vec<DiagnosticRevision<Episode, Intent>>,
    /// Transaction replay data, authenticated against original revision bodies before proposal.
    pub historical_episodes: Vec<Episode>,
    pub checkpoint: DiagnosticCheckpoint<Episode>,
}

/// A question can need every row of a poll, and not only the row that it is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WholePoll {
    /// The one that opened the incident, because the question is about everybody in it.
    First,
    /// The one that saw it last, because the question also names the others who wait.
    Latest,
}
