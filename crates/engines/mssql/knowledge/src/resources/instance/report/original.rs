//! One saved capture of the shared instance. Its dataset says which populations it holds.
use super::{InstanceResourceReport, ProcessCpuReport, numa_nodes, operational, process_cpu::profile, unavailable};
use crate::{
    facts::snapshot::FactIn,
    read_sources::resources::SCHEDULERS,
    resources::{
        instance::INSTANCE_RESOURCES_SOURCE,
        performance::report::counter_set,
        processor::{MSSQL_CPU_HISTORY_SOURCE, MSSQL_CPU_POOLS_SOURCE, PROCESSOR_TOPOLOGY_SOURCE},
        processor_capture::ProcessorRead,
        sample::{ResourcePoint, cpu_profile_row},
    },
};
use culprit_model::{Error, Result, locate_error};
use culprit_protocol::{CollectionStop, DatasetFields, own_rows::HostRow, saved_report::OwnRead};

/// What a report about the instance rests on: the server, its schedulers and its processors. The same capture can hold more.
pub const SOURCES: &[&str] = &[
    INSTANCE_RESOURCES_SOURCE,
    SCHEDULERS.id,
    PROCESSOR_TOPOLOGY_SOURCE,
    MSSQL_CPU_POOLS_SOURCE,
    MSSQL_CPU_HISTORY_SOURCE,
];

/// The server as a whole, or only its processors. A capture of its memory nodes makes a report of its own.
pub fn explain<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<InstanceResourceReport> {
    if read.dataset == DatasetFields::Operational {
        return operational::explain(read);
    }
    let mut report = unavailable();
    report.process_cpu = Some(Box::new(explain_cpu(read)?));
    Ok(report)
}

/// The processor time of one capture, without the rest of the instance.
pub fn explain_cpu<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<ProcessCpuReport> {
    if !ProcessorRead::ProcessCpu.matches_lent(read) {
        return Err(locate_error!(invalid()));
    }
    let rows = read.rows.iter().map(|row| cpu_profile_row(row.sample, ResourcePoint::lent::<Row>(row)));
    let mut report = profile::explain_rows(read.context.clone(), read.declared, rows, read.is_complete())?;
    report.capture = Some(read.capture.clone());
    Ok(report)
}

/// The nodes of one capture. Any other capture of the instance is refused.
pub fn explain_nodes<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<InstanceResourceReport> {
    if !ProcessorRead::NumaNodes.matches_lent(read) {
        return Err(locate_error!(invalid()));
    }
    let rows = read.rows.iter().map(|row| Ok((row.sample.source.as_str(), counter_set(row)?)));
    numa_nodes::explain_populations(
        read.context.clone(),
        read.declared,
        &rows.collect::<Result<Vec<_>>>()?,
        read.records,
        read.is_complete(),
    )
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
