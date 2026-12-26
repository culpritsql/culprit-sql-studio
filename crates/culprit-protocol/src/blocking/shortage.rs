//! What a live view says about something that there isn't enough of for everybody who needs it.
use crate::{activity::ActivityWaitClass, derived_diagnosis::DerivedCase};
use culprit_model::{Counter, i18n::ReportText, reports::dashboard::TileStatus};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// The sessions that wait for the same thing right now. The server names nobody whom they wait for, so they are in no
/// chain.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct LiveShortage {
    pub waited_for: ActivityWaitClass,
    /// How many wait for what, and how long the longest of them has waited.
    pub headline: ReportText,
    /// Different sessions.
    pub waiters: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub longest_wait_ms: Option<Counter>,
    pub status: TileStatus,
    /// What to do about it, in the words of the engine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub advice: Option<ReportText>,
    /// What this one look can't say, and which read can.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<ReportText>>", optional)]
    pub notes: Vec<ReportText>,
    /// Who had what they wait for, by the same rules as in an incident about this wait.
    pub case: Box<DerivedCase>,
}
