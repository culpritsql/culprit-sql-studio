//! Saved native history is replayed only from its original typed carrier, never the current pressure point.
use crate::{ManagedInstanceResourceReport, SnapshotDraft as Snapshot, telemetry::RecordedManagedInstanceResourceRead};
pub(crate) fn explain(snapshot: &Snapshot) -> Option<Box<ManagedInstanceResourceReport>> {
    crate::facts::mssql::managed_instance_resources(snapshot).map(|original| {
        Box::new(match original {
            RecordedManagedInstanceResourceRead::Captured { read } => {
                crate::analysis::managed_instance_resources::explain_captured(read).unwrap_or_else(|_| {
                    crate::analysis::managed_instance_resources::unavailable(&crate::message!(
                        "view.mi_resources.invalid"
                    ))
                })
            }
            RecordedManagedInstanceResourceRead::Unavailable { reason } => {
                crate::analysis::managed_instance_resources::unavailable(reason)
            }
        })
    })
}
