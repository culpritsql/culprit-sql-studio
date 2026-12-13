//! Independent original replay through the existing full-population identity/conflict policy.
use crate::SnapshotDraft as Snapshot;
pub(crate) fn explain(
    snapshot: &Snapshot,
) -> Option<Vec<culprit_mssql::resources::instance::report::InstanceResourceReport>> {
    super::recorded_operational::explain(
        &crate::facts::mssql::numa_nodes(snapshot),
        crate::analysis::instance_resources::explain_numa_recorded,
        culprit_mssql::resources::instance::report::numa_nodes::unavailable,
        culprit_model::message!("view.numa_nodes.invalid"),
        |shown, total| {
            culprit_model::message!(
                "view.numa_nodes.limited",
                shown = culprit_model::format::digits(shown.to_string()),
                total = culprit_model::format::digits(total.to_string())
            )
        },
    )
}
