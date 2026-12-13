use super::admit_explanation;
use crate::SnapshotDraft as Snapshot;

pub(super) fn explain(
    snapshot: &mut Snapshot,
) -> Option<Box<culprit_protocol::reports::replication_report::ReplicationReport>> {
    let captured = snapshot.pressure.as_ref()?.native.replication.as_ref()?;
    let result = crate::analysis::replication::explain(captured, true).map(Box::new);
    admit_explanation(
        snapshot,
        crate::source_id::REPLICATION.into(),
        culprit_model::message!("view.replication.invalid"),
        result,
    )
}
