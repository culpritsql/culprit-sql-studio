//! Status of the durable synthesis queue, independent of evidence payloads.
use crate::failing::rule_of;
use culprit_evidence::original_projection::references::RefusedOriginal;
use culprit_model::time::canonical_time;
use culprit_protocol::{DiagnosticCaptureRef, RefusedEvidence};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug)]
pub enum SynthesisTurn {
    Idle,
    Deferred {
        reason: SynthesisDeferral,
    },
    Committed {
        primary: DiagnosticCaptureRef,
        output: DiagnosticCaptureRef,
        queue_retired: bool,
        /// What later analyses will miss of it. An analysis that stays queued tries to save it again.
        lost: Option<LostMemory>,
        /// The incidents that had to go without their evidence. The analysis itself went well.
        refused: Vec<RefusedIncident>,
        /// The captures that it would have read and that nobody can use, also those that no incident refers to.
        refused_captures: Vec<RefusedCapture>,
    },
    Failed {
        primary: DiagnosticCaptureRef,
        code: culprit_model::ErrorCode,
        rule: String,
    },
    /// Its incidents went on without anything that a reader doesn't know yet. The archive has their steps all the same.
    NothingNew {
        primary: DiagnosticCaptureRef,
    },
}
impl SynthesisTurn {
    /// The capture that doesn't wait for an analysis any more. Its room can be used again.
    pub fn ended(&self) -> Option<&DiagnosticCaptureRef> {
        match self {
            Self::Committed { primary, .. } | Self::Failed { primary, .. } | Self::NothingNew { primary } => {
                Some(primary)
            }
            Self::Idle | Self::Deferred { .. } => None,
        }
    }
}
/// An incident whose evidence belongs to something else, which is a fault in Culprit, and the rule that found it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RefusedIncident {
    pub incident: String,
    pub rule: String,
}
impl From<RefusedEvidence> for RefusedIncident {
    fn from(refused: RefusedEvidence) -> Self {
        Self { incident: refused.incident, rule: rule_of(&refused.error) }
    }
}
/// A capture that an analysis goes without, and the rule that found it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RefusedCapture {
    pub capture: DiagnosticCaptureRef,
    pub rule: String,
}
impl From<&RefusedOriginal> for RefusedCapture {
    fn from(refused: &RefusedOriginal) -> Self {
        Self { capture: refused.capture.clone(), rule: rule_of(&refused.why) }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum LostMemory {
    /// The numbers of its hour, which later hours are compared with.
    Hours,
    /// Its answers, which are all that is left of an incident when its originals are gone.
    IncidentAnswers,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SynthesisDeferral {
    NativeCaptureOwned,
    QueueBackpressure,
    PolicyMismatch,
    LocalBudget,
}

/// Local queue health, independent of native source health or the clocks represented by retained rows.
#[derive(Clone, Debug)]
pub struct SynthesisBacklog {
    pub pending: u32,
    pub failed: u32,
    pub oldest_pending: Option<SynthesisQueuedCapture>,
    pub failure_watermark: SynthesisFailureWatermark,
}
#[derive(Clone, Debug)]
pub struct SynthesisQueuedCapture {
    pub primary: DiagnosticCaptureRef,
    /// UTC enqueue time. It is never an original database observation or event timestamp.
    pub queued_at: String,
}

/// Constant-size durable failure memory. Policy replacement and original eviction never clear a known loss.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SynthesisFailureWatermark {
    pub total: u64,
    pub latest: Option<SynthesisFailure>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SynthesisFailure {
    pub primary: DiagnosticCaptureRef,
    pub code: culprit_model::ErrorCode,
    /// UTC local failure settlement time, distinct from every original/native observation clock.
    pub failed_at: String,
}
impl SynthesisFailureWatermark {
    pub fn is_valid(&self) -> bool {
        (self.total == 0 && self.latest.is_none())
            || (self.total > 0
                && self.total <= i64::MAX as u64
                && self.latest.as_ref().is_some_and(|failure| {
                    failure.primary.is_valid()
                        && canonical_time(&failure.failed_at).is_ok_and(|time| time == failure.failed_at)
                }))
    }
}
