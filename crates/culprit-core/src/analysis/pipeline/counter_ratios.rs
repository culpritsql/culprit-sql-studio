use super::admit_explanation;
use crate::SnapshotDraft as Snapshot;

pub(super) fn explain(
    snapshot: &mut Snapshot,
) -> Option<Box<culprit_mssql_portable::reports::performance::CounterRatioReport>> {
    let samples = snapshot.pressure.as_ref()?.native.resource_counters.as_ref()?;
    let samples = samples.iter().filter(|sample| !sample.ratios.is_empty()).cloned().collect::<Vec<_>>();
    if samples.is_empty() {
        return None;
    }
    let source = snapshot.sources.iter().find(|source| source.source == crate::source_id::PERFORMANCE_COUNTERS);
    let result = crate::analysis::counter_ratios::explain(&samples, source, true).map(Box::new);
    admit_explanation(
        snapshot,
        crate::source_id::PERFORMANCE_COUNTERS.into(),
        culprit_model::message!("view.counter_ratios.invalid"),
        result,
    )
}
