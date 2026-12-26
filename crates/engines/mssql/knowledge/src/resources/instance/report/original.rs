//! One saved capture of the shared instance. Its dataset says which populations it holds.
use super::{InstanceResourceReport, ProcessCpuReport, numa_nodes, operational, process_cpu::profile, unavailable};
use crate::{
    dataset::MssqlDataset,
    facts::snapshot::OwnSource,
    resources::{processor_capture::ProcessorRead, sample::ResourceSample},
};
use culprit_model::{Error, Result, locate_error};
use culprit_protocol::{
    CollectionStop, DatasetFields, DiagnosticCaptureRef,
    captured_snapshot::{CapturedSnapshotRead, VerifiedPopulation, VerifiedSnapshotRead},
};

pub fn explain_source<'a, Source: OwnSource>(
    source: &'a Source,
    rows: impl IntoIterator<Item = &'a Source::Row>,
    read_complete: bool,
) -> Result<InstanceResourceReport> {
    project(VerifiedPopulation::bind(source, rows, read_complete)?, None)
}

pub fn explain_captured<Source: OwnSource>(
    read: &CapturedSnapshotRead<Source, Source::Row>,
) -> Result<InstanceResourceReport> {
    let population = read.verified_population().map_err(|_| locate_error!(invalid()))?;
    project(population, Some(&read.origin.capture))
}

pub fn explain_verified<Source: OwnSource>(
    read: &VerifiedSnapshotRead<Source, Source::Row>,
) -> Result<InstanceResourceReport> {
    project(read.population(), Some(&read.as_read().origin.capture))
}

/// The nodes of one capture. Any other capture of the instance is refused.
pub fn explain_nodes<Source: OwnSource>(
    read: &CapturedSnapshotRead<Source, Source::Row>,
) -> Result<InstanceResourceReport> {
    if !ProcessorRead::NumaNodes.matches_source::<Source::Row>(&read.description) {
        return Err(locate_error!(invalid()));
    }
    explain_captured(read)
}

/// The processor time of one capture, without the rest of the instance.
pub fn explain_cpu<Source: OwnSource>(read: &CapturedSnapshotRead<Source, Source::Row>) -> Result<ProcessCpuReport> {
    if !read.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let mut report = cpu_profile(&read.description, &read.observations, read.read_complete)?;
    report.capture = Some(read.origin.capture.clone());
    Ok(report)
}

fn project<Source: OwnSource>(
    population: VerifiedPopulation<'_, Source, Source::Row>,
    capture: Option<&DiagnosticCaptureRef>,
) -> Result<InstanceResourceReport> {
    let source = population.source();
    let read_complete = population.is_read_complete();
    let header = source.operational_header().ok_or_else(|| locate_error!(invalid()))?;
    let holds = |dataset: MssqlDataset| header.dataset == DatasetFields::Native(dataset.into());
    if holds(MssqlDataset::ProcessCpu) {
        let mut cpu = cpu_profile(source, population.into_rows(), read_complete)?;
        cpu.capture = capture.cloned();
        let mut report = unavailable();
        report.process_cpu = Some(Box::new(cpu));
        return Ok(report);
    }
    if holds(MssqlDataset::NumaNodes) {
        if !ProcessorRead::NumaNodes.matches_source::<Source::Row>(source) {
            return Err(locate_error!(invalid()));
        }
        return numa_nodes::explain_rows(
            source.operational_context()?,
            &header.sources,
            population.into_rows(),
            header.records,
            read_complete,
        );
    }
    match header.dataset {
        DatasetFields::Operational => operational::recorded_read(population)?.explain(),
        _ => Err(locate_error!(invalid())),
    }
}

fn cpu_profile<'a, Source: OwnSource>(
    source: &Source,
    rows: impl IntoIterator<Item = &'a Source::Row>,
    read_complete: bool,
) -> Result<ProcessCpuReport>
where
    Source::Row: 'a,
{
    if !ProcessorRead::ProcessCpu.matches_source::<Source::Row>(source) {
        return Err(locate_error!(invalid()));
    }
    let header = source.operational_header().ok_or_else(|| locate_error!(invalid()))?;
    let rows = rows.into_iter().map(ResourceSample::cpu_profile_row);
    profile::explain_rows(source.operational_context()?, &header.sources, rows, read_complete)
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
