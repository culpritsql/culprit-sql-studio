//! Processors, schedulers and memory of the shared instance, and saved reads of its processors.
use super::{count, replayed};
use crate::{
    facts::scan::{self, OwnScan, SavedIn, SavedOriginals},
    resources::instance::{
        INSTANCE_RESOURCES_SOURCE,
        report::{
            InstanceResourceReport,
            numa_nodes::unavailable as unavailable_nodes,
            original::{explain_cpu, explain_nodes},
            process_cpu::interval::{CpuIntervalUnavailableReason, compare_cpu_originals, unavailable as no_interval},
            snapshot::InstanceSnapshot,
            unavailable_cpu_original, with_cpu_originals,
        },
    },
};
use culprit_check_kit::own_reports::{Refused, ReportContext};
use culprit_model::message;
use culprit_protocol::capture_history::{RecordedRead, explain_entries};

/// One report. If the scan's own reading doesn't hold up, the saved reads are still explained.
pub fn scanned<Scan: OwnScan>(
    context: &ReportContext<'_>,
    scan: &Scan,
) -> Vec<Result<InstanceResourceReport, Refused>> {
    let current = InstanceSnapshot {
        engine: &context.server.engine,
        sources: context.sources,
        aggregate: scan::instance_resources(scan),
        counters: scan.counters(),
    };
    let (current, refused) = match current.explain() {
        Ok(report) => (report, None),
        Err(_) => {
            let reason = message!("view.instance_resources.invalid");
            (None, Some(Refused { source: INSTANCE_RESOURCES_SOURCE.to_owned(), reason }))
        }
    };
    let report = with_saved_cpu(scan, current.map(Box::new));
    refused.map(Err).into_iter().chain(report.map(|report| Ok(*report))).collect()
}

fn with_saved_cpu<Scan: OwnScan>(
    scan: &Scan,
    current: Option<Box<InstanceResourceReport>>,
) -> Option<Box<InstanceResourceReport>> {
    let entries = RecordedRead::replay(SavedOriginals::ProcessCpu.iter(scan));
    // Compare exactly two independent originals. Any withheld or conflicting entry prevents selection.
    let interval = match entries.as_slice() {
        [Ok(RecordedRead::Captured { read: first }), Ok(RecordedRead::Captured { read: second })] => {
            compare_cpu_originals(first, second)
                .unwrap_or_else(|_| no_interval(CpuIntervalUnavailableReason::Incomplete))
        }
        _ => no_interval(CpuIntervalUnavailableReason::Selection),
    };
    let originals = explain_entries(
        entries,
        |original: &SavedIn<Scan>| match original {
            RecordedRead::Captured { read } => explain_cpu(read),
            RecordedRead::Unavailable { reason } => Ok(unavailable_cpu_original(reason)),
        },
        unavailable_cpu_original,
        message!("view.process_cpu.invalid"),
        |shown, total| message!("view.process_cpu.limited", shown = shown, total = total),
    );
    match originals {
        Some(originals) => Some(with_cpu_originals(current, originals, interval)),
        None => current,
    }
}

/// Memory of each processor node, from saved reads only.
pub fn nodes<Scan: OwnScan>(_: &ReportContext<'_>, scan: &Scan) -> Vec<Result<InstanceResourceReport, Refused>> {
    replayed::<Scan, _>(
        SavedOriginals::NumaNodes.iter(scan),
        explain_nodes,
        unavailable_nodes,
        message!("view.numa_nodes.invalid"),
        |shown, total| message!("view.numa_nodes.limited", shown = count(shown), total = count(total)),
    )
}
