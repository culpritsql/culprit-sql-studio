use crate::{SnapshotDraft as Snapshot, telemetry::*};
use culprit_mssql::resources::instance::report::InstanceResourceReport;
use culprit_mssql::resources::instance::report::{
    process_cpu::interval::{CpuIntervalUnavailableReason, unavailable as unavailable_cpu_interval},
    unavailable_cpu_original, with_cpu_originals,
};
pub(super) fn attach(
    snapshot: &Snapshot,
    current: Option<Box<InstanceResourceReport>>,
) -> Option<Box<InstanceResourceReport>> {
    let originals = &crate::facts::mssql::process_cpu_originals(snapshot);
    let positions = RecordedOperationalRead::replay_positions(originals);
    let selected = positions
        .iter()
        .filter_map(|position| position.as_ref().ok().map(|index| &originals[*index]))
        .collect::<Vec<_>>();
    let mut interval = unavailable_cpu_interval(CpuIntervalUnavailableReason::Selection);
    // Exactly two independent originals is deliberate selection, never a plausible surviving/latest pair.
    if positions.len() == 2
        && positions.iter().all(Result::is_ok)
        && let [RecordedOperationalRead::Captured { read: first }, RecordedOperationalRead::Captured { read: second }] =
            selected.as_slice()
    {
        interval = crate::analysis::instance_resources::compare_cpu_originals(first, second)
            .unwrap_or_else(|_| unavailable_cpu_interval(CpuIntervalUnavailableReason::Incomplete));
    }
    let reports = super::super::recorded_operational::explain_positions(
        originals,
        positions,
        crate::analysis::instance_resources::explain_cpu_recorded,
        unavailable_cpu_original,
        culprit_model::message!("view.process_cpu.invalid"),
        |shown, total| culprit_model::message!("view.process_cpu.limited", shown = shown, total = total),
    );
    match reports {
        Some(reports) => Some(with_cpu_originals(current, reports, interval)),
        None => current,
    }
}
