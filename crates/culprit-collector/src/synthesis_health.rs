//! Status of the durable synthesis queue, independent of evidence payloads.
use culprit_model::time::canonical_time;
use culprit_protocol::DiagnosticCaptureRef;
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
        /// False if its numbers are lost for later comparisons. An analysis that stays queued tries it again.
        hours_saved: bool,
    },
    Failed {
        primary: DiagnosticCaptureRef,
        code: culprit_model::ErrorCode,
    },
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
