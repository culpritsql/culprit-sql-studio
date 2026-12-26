//! Whether an interval of a history has everything that ran in it.
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Whether the source recorded for the whole interval. Its borders don't say that: they are the same when the source began
/// in the middle of it.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum IntervalRecording {
    Throughout,
    /// Each number is at least so high. What the interval doesn't have can have run while the source didn't record.
    MaybePartly {
        because: PartlyRecorded,
    },
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum PartlyRecorded {
    /// The history has no older interval, so somebody can have started or emptied it in this one.
    NothingOlder,
    /// It's the last interval, and by now the source has stopped recording.
    Stopped,
}
