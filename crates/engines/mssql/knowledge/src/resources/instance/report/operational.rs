//! A read of the server asks several sources, and each has its own time. A read of a pool has no point of the server.
use super::{InstanceResourceRead, InstanceResourceReport, ProcessCpuReport, SchedulerReport, process_cpu, schedulers};
use crate::{
    facts::snapshot::FactIn,
    read_sources::resources::SCHEDULERS,
    resources::{
        instance::INSTANCE_RESOURCES_SOURCE,
        performance::report::counter_set,
        pool::{MssqlPoolCurrentAuthority, lent_authority},
        processor::PROCESSOR_TOPOLOGY_SOURCE,
        sample::{ResourcePoint, cpu_profile_row},
    },
};
use culprit_model::{Error, Result, StateSourceCoverage, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{
    CollectionStop, ObservationReadContext,
    own_rows::HostRow,
    saved_report::{OwnRead, ReadRow},
};

pub(super) fn explain<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<InstanceResourceReport> {
    let pool = lent_authority(read)?;
    let mut report = match pool {
        Some(authority) if !authority.matches_context(&read.context) => return Err(locate_error!(invalid())),
        Some(_) => super::pool_operational(read.context.clone(), read.header().coverage_state()?, read.is_complete()),
        None => super::explain(&aggregate(read)?)?,
    };
    report.process_cpu = process_cpu(read)?.map(Box::new);
    report.schedulers = schedulers(read, pool)?.map(Box::new);
    Ok(report)
}

/// The one point about the whole server. A read that never asked for it is no read of the server.
fn aggregate<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<InstanceResourceRead> {
    let source = coverage(read, INSTANCE_RESOURCES_SOURCE).ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    let mut points = rows(read, INSTANCE_RESOURCES_SOURCE).map(|row| match ResourcePoint::lent::<Row>(row) {
        Some(ResourcePoint::Instance(point)) => Ok(Box::new(point.clone())),
        _ => Err(locate_error!(invalid())),
    });
    let read = InstanceResourceRead {
        context: ObservationReadContext::Native { context: Box::new(read.context.clone()) },
        source: source.clone(),
        observation: points.next().transpose()?,
        read_complete: read.is_complete(),
    };
    if points.next().is_some() || !read.is_valid() {
        return Err(locate_error!(invalid()));
    }
    Ok(read)
}

fn process_cpu<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<Option<ProcessCpuReport>> {
    let Some(coverage) = coverage(read, PROCESSOR_TOPOLOGY_SOURCE) else { return Ok(None) };
    let rows =
        rows(read, PROCESSOR_TOPOLOGY_SOURCE).map(|row| cpu_profile_row(row.sample, ResourcePoint::lent::<Row>(row)));
    process_cpu::explain_source_rows(read.context.clone(), coverage, rows, read.is_complete()).map(Some)
}

fn schedulers<Row: HostRow>(
    read: &OwnRead<'_, FactIn<Row>>,
    pool: Option<&MssqlPoolCurrentAuthority>,
) -> Result<Option<SchedulerReport>> {
    let Some(coverage) = coverage(read, SCHEDULERS.id) else { return Ok(None) };
    let samples = rows(read, SCHEDULERS.id).map(counter_set).collect::<Result<Vec<_>>>()?;
    schedulers::explain_source_samples(read.context.clone(), coverage, &samples, read.is_complete(), pool).map(Some)
}

fn coverage<'a, Row: HostRow>(read: &OwnRead<'a, FactIn<Row>>, source: &str) -> Option<&'a StateSourceCoverage> {
    read.sources.iter().copied().find(|coverage| coverage.source == source)
}

fn rows<'r, 'a, Row: HostRow>(
    read: &'r OwnRead<'a, FactIn<Row>>,
    source: &'static str,
) -> impl Iterator<Item = &'r ReadRow<'a, FactIn<Row>>> {
    read.rows.iter().filter(move |row| row.sample.source.as_str() == source)
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
