//! Independent original replay through the existing full-population identity/conflict policy.
use super::recorded_operational;
use crate::SnapshotDraft as Snapshot;
pub(crate) fn explain(snapshot: &Snapshot) -> Option<Vec<crate::InstanceResourceReport>> {
    super::recorded_operational::explain(
        &crate::facts::mssql::numa_nodes(snapshot),
        crate::analysis::instance_resources::explain_numa_recorded,
        crate::analysis::instance_resources::unavailable_numa_nodes,
        crate::message!("view.numa_nodes.invalid"),
        |shown, total| {
            crate::message!(
                "view.numa_nodes.limited",
                shown = crate::format::digits(shown.to_string()),
                total = crate::format::digits(total.to_string())
            )
        },
    )
}
