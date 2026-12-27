use crate::{SnapshotDraft as Snapshot, analysis::wait_counters};
use culprit_protocol::reports::wait_counter_report::WaitCounterReport;

pub(super) fn explain(snapshot: &mut Snapshot) -> Option<Box<WaitCounterReport>> {
    if let Ok(report) = wait_counters::explain_snapshot(snapshot) {
        return report.map(Box::new);
    }
    let read = snapshot.pressure.as_ref().and_then(|pressure| pressure.native.wait_counters.as_deref());
    let foreign = read.and_then(wait_counters::recorded_owner).is_some_and(|owner| owner != snapshot.server.engine);
    if !foreign {
        let reason = culprit_model::message!("view.wait_counters.invalid");
        snapshot.record_unavailable_evidence(crate::source_id::WAITS, reason);
    }
    None
}
