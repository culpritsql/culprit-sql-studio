//! Compose native SQL Server resource samples into records for the host.
use crate::{Observation, ObservationBody, Result};
use culprit_model::resources::FileIoCounters;
use culprit_mssql::{
    operations::queues::{QueueKind, QueueSample},
    read_sources,
    resources::processor::{PROCESSOR_TOPOLOGY_SOURCE, Topology},
};

pub fn bind_processor_topology(topology: &Topology) -> Result<Vec<Observation>> {
    let mut rows: Vec<_> = topology
        .gauges()
        .into_iter()
        .map(|sample| {
            Observation::sample(PROCESSOR_TOPOLOGY_SOURCE, sample.key.clone(), ObservationBody::CounterSample(sample))
        })
        .collect();
    if let Some(sample) = topology.cpu_counters() {
        rows.push(Observation::sample(
            PROCESSOR_TOPOLOGY_SOURCE,
            sample.key()?,
            ObservationBody::CounterSet(Box::new(sample.clone())),
        ));
    }
    Ok(rows)
}

pub fn bind_queue(sample: QueueSample) -> Observation {
    let (source, key) = match sample.kind {
        QueueKind::MemoryGrants => (read_sources::activity::PENDING_GRANTS.id, "memory-grants"),
        QueueKind::WorkerTasks => (read_sources::activity::WORKER_QUEUE.id, "worker-tasks"),
        QueueKind::CompilationRequests => (read_sources::query_store::COMPILATION_QUEUE.id, "compilation-requests"),
    };
    Observation::engine_sample(source, key, super::MssqlFact::Queue(sample).into())
}
pub fn bind_file_io(rows: Vec<FileIoCounters>) -> Vec<Observation> {
    rows.into_iter()
        .map(|row| {
            Observation::engine_sample(
                read_sources::resources::FILE_LATENCY.id,
                format!("{}:{}", row.native_database_id, row.file_id),
                super::MssqlFact::FileIo(Box::new(row)).into(),
            )
        })
        .collect()
}

pub fn bind_operational_batch(batch: culprit_mssql::operations::current::OperationalBatch) -> Result<Vec<Observation>> {
    use culprit_mssql::operations::current::OperationalPopulation as Population;
    let source = batch.source;
    Ok(match batch.population {
        Population::Storage(rows) => super::bind_operational_rows(source, *rows)?,
        Population::Files(rows) => bind_file_io(rows),
        Population::Counters(rows) => {
            rows.into_iter().map(|row| Observation::from_counters(source, row)).collect::<Result<_>>()?
        }
        Population::Queue(sample) => vec![bind_queue(sample)],
        Population::Cleanup(row) => vec![super::bind_cleanup_row(*row)],
        Population::Topology(row) => bind_processor_topology(&row)?,
        Population::Gateways(rows) => rows.into_iter().map(super::bind_compiler_gateway).collect(),
        Population::InstanceResources(point) => vec![Observation::engine_sample(
            source,
            point.key()?,
            super::MssqlFact::MssqlInstanceResources(point).into(),
        )],
        Population::DatabaseProperties(point) => vec![super::bind_database_property(*point)?],
        Population::ConfiguredLogRates(point) => vec![Observation::engine_sample(
            source,
            point.key()?,
            super::MssqlFact::ConfiguredLogRateLimits(point).into(),
        )],
    })
}
