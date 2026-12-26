use crate::{QueryStat, SnapshotDraft as Snapshot};
use culprit_check_kit::recorded_waits::{LockTotal, RecordedLocks, WaitSource};

pub(super) fn wait_source(snapshot: &Snapshot) -> WaitSource {
    let owner = culprit_portable_roster::builtin_roster().require(&snapshot.server.engine).unwrap();
    let kind = snapshot.workload.as_ref().and_then(|workload| workload.kind());
    crate::own_policies(&owner.id()).waits.history.wait_source(kind)
}

fn read_locks(snapshot: &Snapshot, query: &QueryStat) -> Option<RecordedLocks> {
    RecordedLocks::from_query(query, wait_source(snapshot))
}

mod tests;
