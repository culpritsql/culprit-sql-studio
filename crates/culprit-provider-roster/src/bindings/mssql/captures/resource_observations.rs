//! Compose native SQL Server resource samples into records for the host.
use culprit_core::{Observation, ObservationBody};
use culprit_model::error::Result;
use culprit_model::resources::FileIoCounters;
use culprit_mssql::{
    operations::queues::QueueSample,
    read_sources,
    resources::{
        files::file_io_key,
        processor::{PROCESSOR_TOPOLOGY_SOURCE, Topology},
    },
};

pub(super) fn bind_processor_topology(topology: &Topology) -> Result<Vec<Observation>> {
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

fn bind_queue(sample: QueueSample) -> Observation {
    let source = sample.kind.source_id();
    let key = sample.kind.observation_key();
    Observation::engine_sample(source, key, super::MssqlFact::Queue(sample).into())
}
fn bind_file_io(rows: Vec<FileIoCounters>) -> Vec<Observation> {
    rows.into_iter()
        .map(|row| {
            let key = file_io_key(&row);
            Observation::engine_sample(
                read_sources::resources::FILE_LATENCY.id,
                key,
                super::MssqlFact::FileIo(Box::new(row)).into(),
            )
        })
        .collect()
}

fn bind_database_property(
    point: culprit_mssql::catalog::database_properties::DatabasePropertiesObservation,
) -> Result<Observation> {
    Ok(Observation::sample(
        culprit_mssql::catalog::database_properties::DATABASE_PROPERTIES_SOURCE,
        point.key()?,
        ObservationBody::Engine(super::MssqlFact::DatabaseProperties(Box::new(point)).into()),
    ))
}

pub(super) fn bind_operational_batch(
    batch: culprit_mssql::operations::current::OperationalBatch,
) -> Result<Vec<Observation>> {
    use culprit_mssql::operations::current::OperationalPopulation as Population;
    let source = batch.source;
    Ok(match batch.population {
        Population::Storage(rows) => rows.into_samples(source, |row| super::storage::bind_storage_row(source, row))?,
        Population::Files(rows) => bind_file_io(rows),
        Population::Counters(rows) => {
            rows.into_iter().map(|row| Observation::from_counters(source, row)).collect::<Result<_>>()?
        }
        Population::Queue(sample) => vec![bind_queue(sample)],
        Population::Cleanup(row) => vec![super::cleanup::bind_cleanup_row(*row)],
        Population::Topology(row) => bind_processor_topology(&row)?,
        Population::Gateways(rows) => rows.into_iter().map(super::bind_compiler_gateway).collect(),
        Population::InstanceResources(point) => vec![Observation::engine_sample(
            source,
            point.key()?,
            super::MssqlFact::MssqlInstanceResources(point).into(),
        )],
        Population::DatabaseProperties(point) => vec![bind_database_property(*point)?],
        Population::ConfiguredLogRates(point) => vec![Observation::engine_sample(
            source,
            point.key()?,
            super::MssqlFact::ConfiguredLogRateLimits(point).into(),
        )],
    })
}

#[cfg(test)]
mod tests {
    use super::{PROCESSOR_TOPOLOGY_SOURCE, Topology, bind_processor_topology};
    use culprit_core::ObservationBody;
    use culprit_model::{
        MeasurementScope, ResetMarker,
        measurement::CounterUnit,
        native_counters::{CounterNature, MeasurementValue},
    };

    #[test]
    fn bind_processor_topology_emits_three_server_gauges_when_cpu_counters_absent() {
        let topology = Topology::new(8, 8, 2, None).unwrap();
        let rows = bind_processor_topology(&topology).unwrap();
        assert_eq!(rows.len(), 3);
        let values: Vec<_> = rows
            .iter()
            .map(|row| {
                assert!(row.is_valid());
                assert_eq!(row.source.as_str(), PROCESSOR_TOPOLOGY_SOURCE);
                let ObservationBody::CounterSample(sample) = &row.body else { panic!("gauge counter sample") };
                assert_eq!(sample.scope, MeasurementScope::Server);
                assert_eq!(sample.nature, CounterNature::Gauge);
                assert_eq!(sample.unit, CounterUnit::Count);
                assert_eq!(sample.reset, ResetMarker::Unknown);
                sample.value.clone()
            })
            .collect();
        assert_eq!(values, vec![MeasurementValue::count(8), MeasurementValue::count(8), MeasurementValue::count(2),]);

        let zero = Topology::new(64, 0, 0, None).unwrap();
        let zero_rows = bind_processor_topology(&zero).unwrap();
        assert_eq!(zero_rows.len(), 3);
        let ObservationBody::CounterSample(schedulers) = &zero_rows[1].body else { panic!("scheduler gauge") };
        assert_eq!(schedulers.value, MeasurementValue::count(0));
    }
}
