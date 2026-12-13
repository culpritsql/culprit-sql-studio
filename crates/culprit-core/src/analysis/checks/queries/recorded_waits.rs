#[cfg(test)]
use crate::QueryStat;
use crate::SnapshotDraft as Snapshot;
pub(super) use culprit_check_kit::recorded_waits::WaitSource;
#[cfg(test)]
use culprit_check_kit::recorded_waits::{LockTotal, RecordedLocks};

pub(super) fn wait_source(snapshot: &Snapshot) -> WaitSource {
    WaitSource::from_interval_history(matches!(
        snapshot.workload.as_ref().and_then(|workload| workload.kind()),
        Some(culprit_model::WorkloadKind::IntervalHistory)
    ))
}

#[cfg(test)]
pub(super) fn read_locks(snapshot: &Snapshot, query: &QueryStat) -> Option<RecordedLocks> {
    RecordedLocks::from_query(query, wait_source(snapshot))
}

pub(super) fn wait_source_label(source: WaitSource, server_name: &str) -> String {
    match source {
        WaitSource::IntervalHistory => culprit_model::t!("provider.mssql.source.query_store"),
        WaitSource::Engine => server_name.into(),
    }
}

#[cfg(test)]
mod tests;
