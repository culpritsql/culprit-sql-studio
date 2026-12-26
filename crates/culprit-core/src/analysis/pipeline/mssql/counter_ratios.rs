use super::{admit_explanation, owns_snapshot};
use crate::SnapshotDraft as Snapshot;

pub(super) fn explain(
    snapshot: &mut Snapshot,
) -> Option<Box<culprit_mssql_portable::reports::performance::CounterRatioReport>> {
    if !owns_snapshot(snapshot) {
        return None;
    }
    let samples = snapshot.pressure.as_ref()?.native.resource_counters.as_ref()?;
    let mut samples = samples.iter().filter(|sample| !sample.ratios.is_empty()).peekable();
    samples.peek()?;
    let source = snapshot
        .sources
        .iter()
        .find(|source| source.source == culprit_mssql::read_sources::resources::PERFORMANCE_COUNTERS.id);
    let result = culprit_mssql::resources::performance::ratios::explain(samples, source, true).map(Box::new);
    admit_explanation(
        snapshot,
        culprit_mssql::read_sources::resources::PERFORMANCE_COUNTERS.id.into(),
        culprit_model::message!("view.counter_ratios.invalid"),
        result,
    )
}

#[cfg(test)]
mod tests;
