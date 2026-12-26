use crate::{SnapshotDraft as Snapshot, telemetry::*};
use culprit_mssql::resources::instance::report::InstanceResourceReport;
use culprit_mssql::resources::instance::report::process_cpu::interval::compare_cpu_originals;
use culprit_mssql::resources::instance::report::{
    process_cpu::interval::{CpuIntervalUnavailableReason, unavailable as unavailable_cpu_interval},
    unavailable_cpu_original, with_cpu_originals,
};
pub(super) fn attach(
    snapshot: &Snapshot,
    current: Option<Box<InstanceResourceReport>>,
) -> Option<Box<InstanceResourceReport>> {
    let entries =
        RecordedOperationalRead::replay(culprit_mssql::facts::scan::SavedOriginals::ProcessCpu.iter(snapshot));
    let mut interval = unavailable_cpu_interval(CpuIntervalUnavailableReason::Selection);
    // Compare exactly two independent originals. Any withheld or conflicting entry prevents selection.
    if let [
        Ok(RecordedOperationalRead::Captured { read: first }),
        Ok(RecordedOperationalRead::Captured { read: second }),
    ] = entries.as_slice()
    {
        interval = compare_cpu_originals(first, second)
            .unwrap_or_else(|_| unavailable_cpu_interval(CpuIntervalUnavailableReason::Incomplete));
    }
    let reports = super::super::recorded_operational::explain_entries(
        entries,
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
