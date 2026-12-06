//! Bind retained native shared-instance resource facts to the owner's pure interpretation.
use crate::telemetry::MssqlDataset;
use crate::{SnapshotDraft as Snapshot, SourceState, telemetry::*};
use culprit_model::{Result, locate_error, t};
use culprit_mssql::resources::instance::report::{
    self as owner, InstanceResourceReport, ProcessCpuIntervalReport, ProcessCpuReport,
};
// bridge(core-cut): removed by the Core re-export sweep
pub use owner::{
    explain,
    numa_nodes::unavailable as unavailable_numa_nodes,
    process_cpu::interval::{CpuIntervalUnavailableReason, unavailable as unavailable_cpu_interval},
    unavailable_cpu_original, with_cpu_originals,
};

mod numa_nodes;
mod process_cpu;
mod schedulers;
pub use process_cpu::explain_source as explain_process_cpu_source;

pub fn explain_source(
    source: &CollectionDescription,
    observations: &[crate::Observation],
    read_complete: bool,
) -> Result<InstanceResourceReport> {
    if source
        .observation
        .snapshot()
        .is_some_and(|header| header.dataset == SnapshotDataset::Mssql(MssqlDataset::ProcessCpu))
    {
        let mut report = owner::unavailable();
        report.process_cpu = Some(Box::new(process_cpu::explain_profile(source, observations, read_complete)?));
        return Ok(report);
    }
    if source
        .observation
        .snapshot()
        .is_some_and(|header| header.dataset == SnapshotDataset::Mssql(MssqlDataset::NumaNodes))
    {
        return numa_nodes::explain_source(source, observations, read_complete);
    }
    let pool = mssql_pool_current_authority(source)?.filter(|authority| authority.native.is_some());
    let mut report = if let Some(authority) = pool {
        let snapshot =
            source.observation.snapshot().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
        if observations.iter().any(|row| !pool_accepts_operational(authority, snapshot, row)) {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        let mut report = owner::unavailable();
        report.context = Some(ObservationReadContext::Native { context: Box::new(source.snapshot_read_context()?) });
        report.source_state = snapshot.coverage_state()?;
        report.read_complete = Some(read_complete);
        report.limitations.push(t!("view.pool_operational.limit.scope"));
        report
    } else {
        explain(&instance_resource_read(source, observations, read_complete)?)?
    };
    if let Some(coverage) = source.observation.snapshot().and_then(|snapshot| {
        snapshot.sources.iter().find(|source| source.source == crate::source_id::PROCESSOR_TOPOLOGY)
    }) {
        let rows = observations.iter().filter(|row| row.source == coverage.source).collect::<Vec<_>>();
        report.process_cpu = Some(Box::new(process_cpu::explain_source(source, coverage, &rows, read_complete)?));
    }
    if let Some(coverage) = source
        .observation
        .snapshot()
        .and_then(|header| header.sources.iter().find(|source| source.source == crate::source_id::SCHEDULERS))
    {
        let rows = observations.iter().filter(|row| row.source == coverage.source).collect::<Vec<_>>();
        report.schedulers = Some(Box::new(schedulers::explain_source(source, coverage, &rows, read_complete)?));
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
    let mut report = owner::unavailable();
    report.process_cpu = cpu.map(Box::new);
    report.schedulers = schedulers.map(Box::new);
    report.source_state = match source.map(|source| source.state).unwrap_or(SourceState::Unavailable) {
        SourceState::Collected | SourceState::Empty | SourceState::Partial => SourceState::Partial,
        state => state,
    };
    Ok(Some(report))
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
            if !read.is_valid() || !numa_node_header_is_valid(&read.description) {
                return Err(locate_error!(CollectionStop::InvalidPage.error()));
            }
            explain_captured(read)
        }
        RecordedOperationalRead::Unavailable { reason } => Ok(unavailable_numa_nodes(reason)),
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
        RecordedOperationalRead::Unavailable { reason } => Ok(unavailable_cpu_original(reason)),
    }
}

pub fn compare_cpu_originals(
    first: &CapturedOperationalRead,
    second: &CapturedOperationalRead,
) -> Result<ProcessCpuIntervalReport> {
    process_cpu::compare_originals(first, second)
}
