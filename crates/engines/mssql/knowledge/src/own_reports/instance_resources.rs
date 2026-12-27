//! Processors, schedulers and memory of the shared instance, and saved reads of its processors: from a scan, from one saved
//! capture, and as text and JSON.
mod json;
mod text;

use super::{MssqlReport, count, replayed};
use crate::{
    facts::{
        scan::{self, OwnScan, SavedIn, SavedOriginals},
        snapshot::FactIn,
    },
    resources::instance::{
        INSTANCE_RESOURCES_SOURCE,
        report::{
            InstanceResourceReport, invalid_report,
            numa_nodes::unavailable as unavailable_nodes,
            original::{explain, explain_cpu, explain_nodes},
            process_cpu::interval::{CpuIntervalUnavailableReason, compare_cpu_originals, unavailable as no_interval},
            snapshot::InstanceSnapshot,
            unavailable_cpu_original, with_cpu_originals,
        },
    },
};
use culprit_check_kit::own_reports::{Explained, Refused, ReportContext, only};
use culprit_model::{Result, disclosure::SqlDisclosure, error_detail::DeliveryProblem, locate_error, message};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{
    DatasetFields,
    capture_history::{RecordedRead, explain_entries},
    own_rows::HostRow,
    own_scan::RowOf,
    saved_report::{LendsRead, OwnRead, SavedRows},
};
use serde_json::Value;

pub(super) use text::text;

pub(super) const PROCESSORS: DatasetFields<MssqlDataset> = DatasetFields::Native(MssqlDataset::ProcessCpu);
pub(super) const NODES: DatasetFields<MssqlDataset> = DatasetFields::Native(MssqlDataset::NumaNodes);

pub(super) fn scanned<Scan: OwnScan>(context: &ReportContext<'_>, scan: &Scan) -> Explained<MssqlReport> {
    let current = InstanceSnapshot {
        engine: &context.server.engine,
        sources: context.sources,
        aggregate: scan::instance_resources(scan),
        counters: scan.counters(),
    };
    // The scan names a reading that doesn't hold up. The section stays in its place, says it too, and still explains the
    // saved reads.
    let (current, refused) = current.explain().map_or_else(
        |_| {
            let reason = message!("view.instance_resources.invalid");
            (Some(invalid_report()), vec![Refused { source: INSTANCE_RESOURCES_SOURCE.to_owned(), reason }])
        },
        |report| (report, Vec::new()),
    );
    let report = with_saved_cpu(scan, current.map(Box::new));
    Explained { report, refused }.map(MssqlReport::InstanceResources)
}

fn with_saved_cpu<Scan: OwnScan>(
    scan: &Scan,
    current: Option<Box<InstanceResourceReport>>,
) -> Option<Box<InstanceResourceReport>> {
    let entries = RecordedRead::replay(SavedOriginals::ProcessCpu.iter(scan));
    // Compare exactly two independent originals. Any withheld or conflicting entry prevents selection.
    let interval = match entries.as_slice() {
        [Ok(RecordedRead::Captured { read: first }), Ok(RecordedRead::Captured { read: second })] => {
            let compared = first
                .lend_read(PROCESSORS)
                .and_then(|first| compare_cpu_originals::<RowOf<Scan>>(&first, &second.lend_read(PROCESSORS)?));
            compared.unwrap_or_else(|_| no_interval(CpuIntervalUnavailableReason::Incomplete))
        }
        _ => no_interval(CpuIntervalUnavailableReason::Selection),
    };
    let originals = explain_entries(
        entries,
        |original: &SavedIn<Scan>| match original {
            RecordedRead::Captured { read } => explain_cpu::<RowOf<Scan>>(&read.lend_read(PROCESSORS)?),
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
pub(super) fn scanned_nodes<Scan: OwnScan>(_: &ReportContext<'_>, scan: &Scan) -> Explained<MssqlReport> {
    let reports = replayed::<Scan, _>(
        SavedOriginals::NumaNodes.iter(scan),
        |read| explain_nodes::<RowOf<Scan>>(&read.lend_read(NODES)?),
        unavailable_nodes,
        message!("view.numa_nodes.invalid"),
        |shown, total| message!("view.numa_nodes.limited", shown = count(shown), total = count(total)),
    );
    Explained::parts(reports, MssqlReport::NumaNodes)
}

pub(super) fn saved<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<MssqlReport> {
    Ok(MssqlReport::InstanceResources(Box::new(explain(read)?)))
}

pub(super) fn saved_nodes<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<MssqlReport> {
    Ok(MssqlReport::NumaNodes(vec![explain_nodes(read)?]))
}

pub(super) fn shown(report: &InstanceResourceReport, policy: SqlDisclosure) -> Value {
    json::value(report, Some(policy))
}

pub(super) fn local<Row: HostRow>(
    report: &MssqlReport,
    _: &dyn SavedRows<FactIn<Row>>,
    policy: Option<SqlDisclosure>,
) -> Result<Value> {
    let report = match report {
        MssqlReport::InstanceResources(report) => report.as_ref(),
        MssqlReport::NumaNodes(reports) => only(reports)?,
        _ => return Err(locate_error!(DeliveryProblem::Integrity.error())),
    };
    Ok(json::value(report, policy))
}

#[cfg(test)]
mod tests;
