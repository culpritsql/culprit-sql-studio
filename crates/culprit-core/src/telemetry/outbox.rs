//! Local capture ordering is meaningful only within the same intact outbox namespace.
pub use culprit_model::{CaptureIdentity, CaptureRevision};
pub use culprit_protocol::{
    CapturedRange, OutboxCaptureState, OutboxLimits, OutboxRecovery, OutboxReplay, RecoveredQuarantine, SourceWorkState,
};

use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub use super::OutboxProblem;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
pub struct OutboxEntry {
    pub capture: CaptureIdentity,
    pub connection: String,
    pub request: super::CollectionRequest,
    pub state: OutboxCaptureState,
    pub source_work: SourceWorkState,
    #[ts(type = "number")]
    pub charged_bytes: u64,
    pub problem: Option<OutboxProblem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub quarantine_rule: Option<crate::error::NamedRule>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
pub struct OutboxStatus {
    pub outbox_id: String,
    pub limits: OutboxLimits,
    pub captures: u32,
    pub ready: u32,
    pub quarantine_rules: culprit_protocol::QuarantineCounts,
    pub source_debts: u32,
    /// Unconfirmed native shutdowns, distinct from work currently owned by a running capture.
    pub unconfirmed_sources: u32,
    pub unfinished: u32,
    /// Actual baseline attempts waiting for their canonical collector-only connection record.
    pub connection_controls_pending: u32,
    #[ts(type = "number")]
    pub charged_bytes: u64,
    pub entries: Vec<OutboxEntry>,
    pub next_cursor: Option<String>,
}

impl culprit_protocol::OutboxHealthStatus for OutboxStatus {
    fn health_sample(&self) -> culprit_protocol::OutboxHealthSample<'_> {
        culprit_protocol::OutboxHealthSample {
            charged_bytes: self.charged_bytes,
            max_bytes: self.limits.max_bytes,
            captures: self.captures,
            source_debts: self.source_debts,
            unconfirmed_sources: self.unconfirmed_sources,
            unfinished: self.unfinished,
            quarantine_rules: &self.quarantine_rules,
        }
    }
}
