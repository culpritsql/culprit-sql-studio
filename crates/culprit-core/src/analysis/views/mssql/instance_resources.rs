//! Bind retained native shared-instance resource facts to the owner's pure interpretation.

use crate::telemetry::NativeDataset;
use culprit_mssql::resources::instance::INSTANCE_RESOURCES_SOURCE;

use crate::{SnapshotDraft as Snapshot, telemetry::*};
use culprit_model::error_detail::CollectionStop;
use culprit_model::{Result, locate_error};
use culprit_mssql::resources::instance::report::explain;
use culprit_mssql::resources::instance::report::{
    self as owner, InstanceResourceReport, ProcessCpuIntervalReport, ProcessCpuReport,
};
use culprit_mssql_portable::capture::MssqlDataset;

mod numa_nodes;
mod process_cpu;
mod schedulers;
pub use process_cpu::explain_source as explain_process_cpu_source;

pub fn explain_source<'a>(
    source: &CollectionDescription,
    observations: impl IntoIterator<Item = &'a crate::Observation>,
    read_complete: bool,
) -> Result<InstanceResourceReport> {
    let header = source.observation.snapshot().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
    match header.dataset {
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::ProcessCpu)) => {
            let mut report = owner::unavailable();
            report.process_cpu = Some(Box::new(process_cpu::explain_profile(source, observations, read_complete)?));
            return Ok(report);
        }
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::NumaNodes)) => {
            return numa_nodes::explain_source(source, observations, read_complete);
        }
        SnapshotDataset::Operational => {}
        _ => return Err(locate_error!(CollectionStop::InvalidPage.error())),
    }
    let mut rows = Vec::new();
    for row in observations {
        if rows.len() >= header.records as usize {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        rows.push(row);
    }
    let pool = mssql_pool_current_authority(source)?.filter(|authority| authority.native.is_some());
    let mut report = if let Some(authority) = pool {
        if !MssqlPoolOperationalRead::accepts(authority, header, rows.iter().copied(), read_complete) {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        owner::pool_operational(source.snapshot_read_context()?, header.coverage_state()?, read_complete)
    } else {
        explain(&instance_resource_read(source, rows.iter().copied(), read_complete)?)?
    };
    for coverage in &header.sources {
        let selected = || rows.iter().copied().filter(|row| row.source == coverage.source).collect::<Vec<_>>();
        match coverage.source.as_str() {
            crate::source_id::PROCESSOR_TOPOLOGY => {
                report.process_cpu =
                    Some(Box::new(process_cpu::explain_source(source, coverage, &selected(), read_complete)?));
            }
            crate::source_id::SCHEDULERS => {
                report.schedulers =
                    Some(Box::new(schedulers::explain_source(source, coverage, &selected(), read_complete)?));
            }
            _ => {}
        }
    }
    Ok(report)
}

pub fn explain_snapshot(snapshot: &Snapshot) -> Result<Option<InstanceResourceReport>> {
    let cpu = match process_cpu::explain_snapshot(snapshot) {
        Ok(cpu) => cpu,
        Err(_) => Some(owner::process_cpu::invalid_report()),
    };
    let schedulers = match schedulers::explain_snapshot(snapshot) {
        Ok(report) => report,
        Err(_) => Some(owner::schedulers::invalid_report()),
    };
    if let Some(read) = snapshot.pressure.as_ref().and_then(|pressure| pressure.native.instance_resources.as_deref()) {
        let mut report = explain(read)?;
        report.process_cpu = cpu.map(Box::new);
        report.schedulers = schedulers.map(Box::new);
        return Ok(Some(report));
    }
    let source = snapshot.sources.iter().find(|source| source.source == INSTANCE_RESOURCES_SOURCE);
    if source.is_none() && cpu.is_none() && schedulers.is_none() {
        return Ok(None);
    }
    Ok(Some(owner::unavailable_snapshot(source.map(|source| source.state), cpu, schedulers)))
}

pub fn explain_captured(read: &CapturedOperationalRead) -> Result<InstanceResourceReport> {
    if !read.is_valid() {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let mut report = explain_source(&read.description, &read.observations, read.read_complete)?;
    if cpu_profile_header_is_valid(&read.description) {
        report.process_cpu.as_mut().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?.capture =
            Some(read.origin.capture.clone());
    }
    Ok(report)
}

pub fn explain_numa_recorded(recorded: &RecordedOperationalRead) -> Result<InstanceResourceReport> {
    match recorded {
        RecordedOperationalRead::Captured { read } => {
            if !numa_node_header_is_valid(&read.description) {
                return Err(locate_error!(CollectionStop::InvalidPage.error()));
            }
            explain_captured(read)
        }
        RecordedOperationalRead::Unavailable { reason } => Ok(owner::numa_nodes::unavailable(reason)),
    }
}

/// Exact canonical origins/positions remain required; these entry points perform no native work.
pub fn explain_cpu_recorded(original: &RecordedOperationalRead) -> Result<ProcessCpuReport> {
    match original {
        RecordedOperationalRead::Captured { read } => {
            if !read.is_valid() {
                return Err(locate_error!(CollectionStop::InvalidPage.error()));
            }
            let mut report = process_cpu::explain_profile(&read.description, &read.observations, read.read_complete)?;
            report.capture = Some(read.origin.capture.clone());
            Ok(report)
        }
        RecordedOperationalRead::Unavailable { reason } => Ok(owner::unavailable_cpu_original(reason)),
    }
}

pub fn compare_cpu_originals(
    first: &CapturedOperationalRead,
    second: &CapturedOperationalRead,
) -> Result<ProcessCpuIntervalReport> {
    process_cpu::compare_originals(first, second)
}
