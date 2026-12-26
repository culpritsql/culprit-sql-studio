//! Bind the selected scan to its recorded request-memory snapshot.
use crate::SnapshotDraft as Snapshot;
use culprit_model::engine_access::EngineAccess;
use culprit_mssql::memory_queue::QueuePoint;

pub(super) fn qualified(snapshot: &Snapshot, access: EngineAccess) -> Option<QueuePoint> {
    let captured = culprit_mssql::facts::scan::request_memory(snapshot)?;
    if !snapshot.compare_target_namespace(&captured.context.target).allows_comparison() {
        return None;
    }
    QueuePoint::from_recorded(captured, &snapshot.sources, access)
}

#[cfg(test)]
mod tests;
