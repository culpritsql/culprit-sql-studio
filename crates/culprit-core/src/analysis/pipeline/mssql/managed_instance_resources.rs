//! Saved native history is replayed only from its original typed carrier, never the current pressure point.
use crate::{SnapshotDraft as Snapshot, telemetry::RecordedManagedInstanceResourceRead};
use culprit_mssql_portable::reports::managed_instance::ManagedInstanceResourceReport;
pub(crate) fn explain(snapshot: &Snapshot) -> Option<Box<ManagedInstanceResourceReport>> {
    culprit_mssql::facts::scan::managed_instance_resources(snapshot).map(|original| {
        Box::new(match original {
            RecordedManagedInstanceResourceRead::Captured { read } => {
                read.verified_rows().map(|intervals| intervals.explain()).unwrap_or_else(|_| {
                    culprit_mssql::resources::managed_instance::report::unavailable(&culprit_model::message!(
                        "view.mi_resources.invalid"
                    ))
                })
            }
            RecordedManagedInstanceResourceRead::Unavailable { reason } => {
                culprit_mssql::resources::managed_instance::report::unavailable(reason)
            }
        })
    })
}
