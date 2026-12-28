use super::{CollectionDescription, SourceObservation, TelemetryRecord};
use crate::capture_fixtures::memory_clerks::{MemoryClerkCase, memory_clerk_evidence};
use culprit_model::Counter;
use culprit_model::{
    coverage::StateSourceCoverage, native_counters::NativeCounterSet, plan::digest,
    runtime_measurement::MeasurementValue,
};
use culprit_mssql::resources::{
    instance::{
        INSTANCE_RESOURCES_SOURCE, MAX_INSTANCE_RESOURCE_GRANT_REQUESTS, MAX_INSTANCE_RESOURCE_SCHEDULERS,
        MAX_INSTANCE_RESOURCE_WAITING_TASKS, MssqlInstanceResourceObservation,
    },
    processor::Topology,
};
use culprit_protocol::{CollectionTarget, SourcePartition};

pub use culprit_core::telemetry::fixture::cases::ProcessCpuCase;

fn topology_rows(topology: &Topology) -> Vec<TelemetryRecord> {
    let bind = |key: String, body| {
        let source = culprit_mssql::resources::processor::PROCESSOR_TOPOLOGY_SOURCE;
        TelemetryRecord::Operational(culprit_core::Observation::sample(source, key, body))
    };
    let gauges = topology.gauges().into_iter();
    let gauges = gauges.map(|sample| bind(sample.key.clone(), culprit_core::ObservationBody::CounterSample(sample)));
    let cpu = topology.cpu_counters();
    let cpu = cpu.map(|set| bind(set.key().unwrap(), culprit_core::ObservationBody::CounterSet(Box::new(set.clone()))));
    gauges.chain(cpu).collect()
}

/// Manufactured canonical evidence. It proves original replay semantics, never native CPU or cost qualification.
pub fn instance_resource_cpu_evidence(case: ProcessCpuCase) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, mut rows) = instance_resource_evidence(InstanceResourceCase::Exact);
    let epoch = digest(b"canonical-cpu-process");
    let SourcePartition::InstanceLocal { epoch: source_epoch, .. } = &mut source.partition else { panic!() };
    *source_epoch = Some(epoch.clone());
    let CollectionTarget::Shared(owner) = &source.target else { panic!() };
    let mut sample: NativeCounterSet = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/process-cpu.sample.json"
    )))
    .unwrap();
    sample.identity.qualifiers.insert("instance_id".into(), owner.telemetry_id().unwrap());
    sample.identity.qualifiers.insert("instance_epoch".into(), epoch.clone());
    for counter in &mut sample.counters {
        counter.reset = culprit_model::ResetMarker::Generation(epoch.clone());
        if case == ProcessCpuCase::Zero {
            counter.value = MeasurementValue::count(0);
        }
    }
    if case == ProcessCpuCase::Null {
        sample.counters.clear();
    }
    let coverage = if case == ProcessCpuCase::Denied {
        StateSourceCoverage::unavailable(
            culprit_mssql::resources::processor::PROCESSOR_TOPOLOGY_SOURCE.into(),
            culprit_model::ErrorCode::PermissionDenied,
            None,
        )
    } else {
        let topology = Topology::new(64, 8, 2, Some(sample)).unwrap();
        rows.extend(topology_rows(&topology));
        StateSourceCoverage::observed(
            culprit_mssql::resources::processor::PROCESSOR_TOPOLOGY_SOURCE.into(),
            u32::try_from(topology.record_count()).unwrap(),
            case != ProcessCpuCase::Partial,
        )
    };
    let SourceObservation::Snapshot { snapshot: header, .. } = &mut source.observation else { panic!() };
    header.records = rows.len() as u32;
    header.sources.push(coverage);
    assert!(source.partition_is_consistent());
    (source, rows)
}

pub use culprit_core::telemetry::fixture::cases::InstanceResourceCase;

pub fn instance_resource_evidence(case: InstanceResourceCase) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, _) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
    let mut point: MssqlInstanceResourceObservation = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/instance-resources.native.json"
    )))
    .unwrap();
    // Reuse the canonical SharedInstance owner; timed native points keep their own controlled read bounds.
    match case {
        InstanceResourceCase::Exact | InstanceResourceCase::Denied => (),
        InstanceResourceCase::Zero => {
            point.memory.physical_used_kib = Some(Counter::new(0));
            point.memory.system_total_kib = Some(Counter::new(0));
            point.memory.system_available_kib = Some(Counter::new(0));
        }
        InstanceResourceCase::Unreported => {
            point.memory.physical_used_kib = None;
            point.memory.virtual_committed_kib = None;
            point.memory.virtual_available_kib = None;
            point.memory.system_total_kib = None;
            point.memory.system_available_kib = None;
        }
        InstanceResourceCase::Pressure => {
            point.memory.process_physical_low = Some(true);
            point.grant_rows = 1;
            point.grant_waiters = 1;
        }
        InstanceResourceCase::Truncated => {
            point.schedulers.population_rows = MAX_INSTANCE_RESOURCE_SCHEDULERS + 1;
            point.grant_rows = MAX_INSTANCE_RESOURCE_GRANT_REQUESTS + 1;
            point.io_waits.population_rows = MAX_INSTANCE_RESOURCE_WAITING_TASKS + 1;
        }
        InstanceResourceCase::UnknownFlags => {
            point.memory.process_virtual_low = None;
            point.memory.unknown_process_flags = 1;
        }
    }
    let mut rows = Vec::new();
    let coverage = if case == InstanceResourceCase::Denied {
        StateSourceCoverage::unavailable(
            INSTANCE_RESOURCES_SOURCE.into(),
            culprit_model::ErrorCode::PermissionDenied,
            None,
        )
    } else {
        let complete = point.has_complete_population();
        assert!(point.is_valid());
        rows.push(TelemetryRecord::Operational(culprit_core::Observation::sample(
            INSTANCE_RESOURCES_SOURCE,
            point.key().unwrap(),
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlInstanceResources(Box::new(point)),
            )),
        )));
        StateSourceCoverage::observed(INSTANCE_RESOURCES_SOURCE.into(), 1, complete)
    };
    let SourceObservation::Snapshot { snapshot: header, .. } = &mut source.observation else { panic!() };
    header.observed_from = "2020-01-01T11:59:59Z".into();
    header.observed_until = "2020-01-01T12:00:01Z".into();
    header.records = rows.len() as u32;
    header.sources = vec![coverage];
    assert!(header.is_valid());
    assert!(source.partition_is_consistent());
    (source, rows)
}

#[path = "instance_resources/schedulers.rs"]
pub mod schedulers;

#[path = "instance_resources/process_cpu_profile.rs"]
pub mod process_cpu_profile;
