use crate::SnapshotDraft as Snapshot;
mod cpu_originals;
use super::admit_explanation;

pub(crate) fn explain(
    snapshot: &mut Snapshot,
) -> Option<Box<culprit_mssql::resources::instance::report::InstanceResourceReport>> {
    let current = match crate::analysis::instance_resources::explain_snapshot(snapshot) {
        Ok(report) => report.map(Box::new),
        Err(error) => admit_explanation(
            snapshot,
            culprit_mssql::resources::instance::INSTANCE_RESOURCES_SOURCE.into(),
            culprit_model::message!("view.instance_resources.invalid"),
            Err(error),
        ),
    };
    cpu_originals::attach(snapshot, current)
}
