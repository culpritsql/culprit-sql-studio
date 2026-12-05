//! Wording of observed cleanup holders, independent of the capture source.

use culprit_model::resources::{CleanupHolder, OpenTransaction};
use culprit_model::{format, t};

/// What holds cleanup back, and how far behind when known: "session 4242, 5.0M transactions behind".
pub fn cleanup_holder_phrase(h: &crate::OpenTransaction) -> String {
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

pub fn cleanup_holders_phrase(holders: &[crate::OpenTransaction]) -> String {
    format::list(&holders.iter().map(cleanup_holder_phrase).collect::<Vec<_>>())
}
