//! Wording of observed cleanup holders, independent of the capture source.

use culprit_model::resources::{CleanupHolder, OpenTransaction};
use culprit_model::{ClientName, format, t};

/// What holds cleanup back, and how far behind when known: "session 4242, 5.0M transactions behind".
pub fn cleanup_holder_phrase(h: &OpenTransaction) -> String {
    use CleanupHolder::{PreparedTransaction, ReplicationSlot, Session};
    let name = &h.session;
    match (h.holder, h.xid_age.filter(|a| *a > 0.0).map(format::count)) {
        (PreparedTransaction, None) => t!("common.cleanup_holder.prepared", name = name),
        (PreparedTransaction, Some(behind)) => {
            t!("common.cleanup_holder.prepared_behind", name = name, behind = behind)
        }
        (ReplicationSlot, None) => t!("common.cleanup_holder.slot", name = name),
        (ReplicationSlot, Some(behind)) => t!("common.cleanup_holder.slot_behind", name = name, behind = behind),
        (Session, None) => t!("common.cleanup_holder.session", name = name),
        (Session, Some(behind)) => t!("common.cleanup_holder.session_behind", name = name, behind = behind),
    }
}

pub fn cleanup_holders_phrase(holders: &[OpenTransaction]) -> String {
    format::list(&holders.iter().map(cleanup_holder_phrase).collect::<Vec<_>>())
}

/// Positive native retention proof for a replication slot uniquely holding back a complete cleanup horizon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionSlotProof {
    pub key: String,
    pub horizon: culprit_model::resources::CleanupHorizon,
    pub name: String,
    pub transactions: u64,
}

/// Evidence of a selected holder and its independently measured cleanup horizon.
#[derive(Clone, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct RetainedCleanup {
    pub holder: OpenTransaction,
    pub key: String,
    pub horizon: culprit_model::resources::CleanupHorizon,
    pub complete: bool,
    pub tied: u32,
    pub program: Option<ClientName>,
}

/// Owner terminology for a cleanup mechanism whose normalized transaction needs native explanation.
#[derive(Clone, Copy)]
pub struct CleanupWords {
    pub title: fn(&str, &str) -> String,
    pub summary: fn() -> String,
}

/// Horizon evidence qualified by its native owner, before combining it with independent cleanup reads.
#[derive(Default)]
pub struct RetentionDetails {
    pub entries: Vec<culprit_model::cleanup_report::CleanupExplanation>,
    pub boundaries: Vec<culprit_model::cleanup_report::CleanupBoundary>,
    pub coverage_unknown: bool,
    pub order_unknown: bool,
    pub source_unknown: bool,
}
