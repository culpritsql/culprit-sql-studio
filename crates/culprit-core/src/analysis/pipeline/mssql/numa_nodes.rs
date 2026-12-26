//! Independent original replay through the existing full-population identity/conflict policy.
use crate::SnapshotDraft as Snapshot;
pub(crate) fn explain(
    snapshot: &Snapshot,
) -> Option<Vec<culprit_mssql::resources::instance::report::InstanceResourceReport>> {
    super::recorded_operational::explain(
        culprit_mssql::facts::scan::SavedOriginals::NumaNodes.iter(snapshot),
        crate::analysis::instance_resources::explain_numa_recorded,
        culprit_mssql::resources::instance::report::numa_nodes::unavailable,
        culprit_model::message!("view.numa_nodes.invalid"),
        |shown, total| {
            culprit_model::message!(
                "view.numa_nodes.limited",
                shown = culprit_model::i18n::MessageValue::Digits(shown.to_string()),
                total = culprit_model::i18n::MessageValue::Digits(total.to_string())
            )
        },
    )
}
