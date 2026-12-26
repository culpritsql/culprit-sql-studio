//! Portable delivery journal status and quarantine counts.
use culprit_model::error_detail::DeliveryProblem;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum DeliveryPhase {
    Captured,
    Committed,
    DispatchPending,
    AwaitingData,
    PublicationPending,
    AwaitingPublication,
    Published,
    Retired,
    Quarantined,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct DeliveryEntry {
    pub range_id: String,
    pub phase: DeliveryPhase,
    pub attempt: u32,
    pub retry_at_ms: String,
    pub problem: Option<DeliveryProblem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub quarantine_rule: Option<culprit_model::error::NamedRule>,
    pub times: DeliveryTimes,
}
/// When a range first reached each stage, by the collector's clock. Sending it again keeps the first time, so two of
/// them always tell how long the range waited in between.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct DeliveryTimes {
    /// Delivery took the committed range into its queue.
    #[ts(type = "number | null")]
    pub admitted_ms: Option<i64>,
    /// The last of its batches was sent.
    #[ts(type = "number | null")]
    pub dispatched_ms: Option<i64>,
    /// The destination returned every row.
    #[ts(type = "number | null")]
    pub acknowledged_ms: Option<i64>,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
#[ts(export)]
pub struct DeliveryBacklog {
    pub pending: u32,
    pub quarantined: u32,
    pub quarantine_rules: QuarantineCounts,
    /// Collector time, not native measurement time or destination arrival time.
    #[ts(type = "number | null")]
    pub oldest_pending_collection_ms: Option<i64>,
    /// The oldest one that was never sent in full. The others only wait until the destination shows them.
    #[ts(type = "number | null")]
    pub oldest_unsent_collection_ms: Option<i64>,
}

/// Counts of current quarantines across all pages.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
#[ts(export)]
pub struct QuarantineCounts {
    pub by_rule: std::collections::BTreeMap<culprit_model::error::NamedRule, u32>,
    pub unknown: u32,
    pub overflow: u32,
}
impl QuarantineCounts {
    pub fn total(&self) -> u32 {
        let Self { by_rule, unknown, overflow } = self;
        by_rule.values().sum::<u32>() + unknown + overflow
    }
}
