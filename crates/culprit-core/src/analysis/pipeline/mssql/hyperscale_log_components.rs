use super::admit_explanation;
use crate::SnapshotDraft as Snapshot;
pub(crate) fn explain(
    snapshot: &mut Snapshot,
) -> Option<Box<culprit_mssql::resources::hyperscale_log_components::HyperscaleLogComponentReport>> {
    match crate::analysis::hyperscale_log_components::explain_snapshot(snapshot) {
        Ok(report) => report.map(Box::new),
        Err(error) => admit_explanation(
            snapshot,
            culprit_mssql::resources::hyperscale_log_components::HYPERSCALE_LOG_COMPONENTS_SOURCE.into(),
            culprit_model::message!("view.hyperscale_log_components.invalid"),
            Err(error),
        ),
    }
}
