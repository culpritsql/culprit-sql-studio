//! What the archive couldn't give back. A sample that is damaged or too large stays so, and asking for it at every poll
//! would read megabytes for the same answer.

use super::Outbox;
use culprit_collector::{delivery::recovery::EvidenceProblem, service::UnusableEvidence};
use culprit_model::{CaptureIdentity, Error, OriginalDigest, Result};
use culprit_protocol::DiagnosticEvidenceRef;
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

const MAX_REMEMBERED: usize = 256;

/// Unusable samples that the operator hasn't heard of yet.
pub(super) type Untold = tokio::sync::watch::Sender<Vec<UnusableEvidence>>;

/// One read of evidence that isn't in the queue.
#[derive(Clone, Copy)]
pub(crate) struct EvidenceRead<'a> {
    pub operation: &'static str,
    pub connection: &'a str,
    pub capture: &'a CaptureIdentity,
    /// None when the whole sample is read.
    pub row: Option<&'a DiagnosticEvidenceRef>,
}

/// Every handle of the queue has the same one.
#[derive(Clone, Default)]
pub(super) struct Remembered(Arc<Mutex<VecDeque<Known>>>);
impl Remembered {
    fn known(&self) -> MutexGuard<'_, VecDeque<Known>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
struct Known {
    observation: String,
    row: Option<OriginalDigest>,
    problem: EvidenceProblem,
    error: Error,
}
impl Known {
    fn answers(&self, read: EvidenceRead<'_>) -> bool {
        self.observation == read.capture.observation_id && self.row.as_ref() == read.row.map(|row| &row.record_id)
    }
}

impl Outbox {
    /// The answer of an earlier read of the same thing. What is only missing may still arrive, so that is asked again.
    pub(crate) fn known_unusable(&self, read: EvidenceRead<'_>) -> Result<()> {
        let remembered = self.unusable.known();
        match remembered.iter().find(|known| known.answers(read)) {
            Some(known) if known.problem != EvidenceProblem::MissingCapture => Err(known.error.clone()),
            _ => Ok(()),
        }
    }

    /// Keeps the error if it says something about the evidence itself. The operator hears about each sample once.
    pub(crate) fn unusable(&self, read: EvidenceRead<'_>, error: &Error) {
        let Some(problem) = EvidenceProblem::of(error) else { return };
        let observation = &read.capture.observation_id;
        let mut remembered = self.unusable.known();
        if remembered.iter().any(|known| known.answers(read) && known.problem == problem) {
            return;
        }
        if !remembered.iter().any(|known| known.observation == *observation && known.problem == problem) {
            self.untold.send_modify(|untold| {
                if untold.len() < MAX_REMEMBERED {
                    untold.push(UnusableEvidence {
                        connection: read.connection.to_owned(),
                        operation: read.operation,
                        capture: read.capture.clone(),
                        stream: read.row.map(|row| row.stream),
                        problem,
                        error: error.clone(),
                    });
                }
            });
        }
        if remembered.len() == MAX_REMEMBERED {
            remembered.pop_front();
        }
        remembered.push_back(Known {
            observation: observation.clone(),
            row: read.row.map(|row| row.record_id.clone()),
            problem,
            error: error.clone(),
        });
    }
}

impl super::OutboxDelivery {
    /// The samples that turned out to be unusable since the last call.
    pub(crate) fn take_unusable(&self) -> Vec<UnusableEvidence> {
        self.untold.send_replace(Vec::new())
    }
}
