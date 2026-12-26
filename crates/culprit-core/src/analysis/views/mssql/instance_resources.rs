//! Bind retained native shared-instance resource facts to the owner's pure interpretation.

use crate::telemetry::NativeDataset;
use culprit_mssql::{
    facts::scan,
    resources::{
        instance::report::{operational, snapshot::InstanceSnapshot},
        processor_capture::ProcessorRead,
    },
};

use crate::{SnapshotDraft as Snapshot, telemetry::*};
use culprit_model::error_detail::CollectionStop;
use culprit_model::{Result, locate_error};
use culprit_mssql::resources::instance::report::{self as owner, InstanceResourceReport, ProcessCpuReport};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{DiagnosticCaptureRef, captured_snapshot::VerifiedPopulation};

mod process_cpu;

pub fn explain_source<'a>(
    source: &'a CollectionDescription,
    observations: impl IntoIterator<Item = &'a crate::Observation>,
    read_complete: bool,
) -> Result<InstanceResourceReport> {
    project(VerifiedPopulation::bind(source, observations, read_complete)?, None)
}

fn project(
    population: VerifiedPopulation<'_, CollectionDescription, crate::Observation>,
    capture: Option<&DiagnosticCaptureRef>,
) -> Result<InstanceResourceReport> {
    let source = population.source();
    let read_complete = population.is_read_complete();
    let header = source.observation.snapshot().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
    match header.dataset {
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::ProcessCpu)) => {
            let mut cpu = process_cpu::explain_profile(source, population.into_rows(), read_complete)?;
            cpu.capture = capture.cloned();
            let mut report = owner::unavailable();
            report.process_cpu = Some(Box::new(cpu));
            Ok(report)
        }
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::NumaNodes)) => {
            if !ProcessorRead::NumaNodes.matches_source(source) {
                return Err(locate_error!(CollectionStop::InvalidPage.error()));
            }
            owner::numa_nodes::explain_rows(
                source.snapshot_read_context()?,
                &header.sources,
                population.into_rows(),
                header.records,
                read_complete,
            )
        }
        SnapshotDataset::Operational => operational::recorded_read(population)?.explain(),
        _ => Err(locate_error!(CollectionStop::InvalidPage.error())),
    }
}

fn snapshot_resources(snapshot: &Snapshot) -> InstanceSnapshot<'_> {
    let native = snapshot.pressure.as_ref().map(|pressure| &pressure.native);
    InstanceSnapshot {
        engine: &snapshot.server.engine,
        sources: &snapshot.sources,
        aggregate: native.and_then(|read| read.instance_resources.as_deref()),
        counters: native.and_then(|read| read.resource_counters.as_deref()).unwrap_or_default(),
    }
}

pub fn explain_snapshot(snapshot: &Snapshot) -> Result<Option<InstanceResourceReport>> {
    snapshot_resources(snapshot).explain()
}

/// Does a missing section leave something unexplained that the scan read?
pub fn has_inputs(snapshot: &Snapshot) -> bool {
    let InstanceSnapshot { aggregate, sources, .. } = snapshot_resources(snapshot);
    scan::has_instance_resource_inputs(snapshot, aggregate.is_some(), sources)
}

pub fn explain_captured(read: &CapturedOperationalRead) -> Result<InstanceResourceReport> {
    let population = read.verified_population().map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?;
    project(population, Some(&read.origin.capture))
}

pub(crate) fn explain_verified(read: &VerifiedOperationalRead) -> Result<InstanceResourceReport> {
    project(read.population(), Some(&read.as_read().origin.capture))
}

pub fn explain_numa_recorded(recorded: &RecordedOperationalRead) -> Result<InstanceResourceReport> {
    match recorded {
        RecordedOperationalRead::Captured { read } => {
            if !ProcessorRead::NumaNodes.matches_source(&read.description) {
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

#[cfg(test)]
mod schedulers {
    mod tests;
}
