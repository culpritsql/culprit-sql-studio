use crate::SnapshotDraft as Snapshot;
pub(super) fn explain(
    snapshot: &mut Snapshot,
) -> Option<Box<culprit_protocol::reports::wait_counter_report::WaitCounterReport>> {
    let result = crate::analysis::wait_counters::explain_snapshot(snapshot);
    match result {
        Ok(report) => report.map(Box::new),
        Err(_) => {
            let foreign = snapshot
                .pressure
                .as_ref()
                .and_then(|pressure| pressure.native.wait_counters.as_deref())
                .and_then(|read| {
                    if let Some(authority) = &read.pool_current {
                        Some(authority.before.pool.engine.clone())
                    } else {
                        read.context.as_ref()?.native().map(|context| context.target.engine())
                    }
                })
                .is_some_and(|owner| owner != snapshot.server.engine.clone());
            if !foreign {
                snapshot.record_unavailable_evidence(
                    crate::source_id::WAITS,
                    culprit_model::message!("view.wait_counters.invalid"),
                );
            }
            None
        }
    }
}
