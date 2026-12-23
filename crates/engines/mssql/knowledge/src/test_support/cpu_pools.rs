//! The CPU time of one resource pool.
use crate::resources::processor::{MSSQL_CPU_POOL_KIND, MSSQL_CPU_POOL_OBJECT};
use culprit_model::native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet};
use culprit_model::plan::digest;
use culprit_model::runtime_measurement::MeasurementValue;
use culprit_model::time::ResetMarker;
use culprit_model::{MeasurementScope, NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition, canonical_time};

pub fn context() -> NativeReadContext {
    let member = SharedResourceIdentity {
        engine: crate::ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("native-machine"),
        native: NativeIdentity::new("native-instance"),
    };
    NativeReadContext {
        target: CollectionTarget::Shared(member.clone()),
        partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some(digest(b"original-cpu")) },
        observed_from: "2020-01-01T05:59:59Z".into(),
        observed_until: "2020-01-01T06:00:01Z".into(),
        database_writable: None,
    }
}

pub fn sample(kind: &str, object: &str, id: &str) -> NativeCounterSet {
    let context = context();
    let CollectionTarget::Shared(member) = &context.target else { panic!() };
    NativeCounterSet {
        identity: NativeIdentity::new(id)
            .qualified("kind", kind)
            .qualified("native_object", object)
            .qualified("instance_id", member.telemetry_id().unwrap())
            .qualified("instance_epoch", context.partition.native_epoch().unwrap()),
        scope: MeasurementScope::Server,
        counters: vec![],
        ratios: vec![],
        ratio_gaps: vec![],
        properties: [
            ("observed_at".into(), canonical_time("2020-01-01T06:00:00Z").unwrap()),
            ("started_at_ticks".into(), "100".into()),
            ("sample_ms_ticks".into(), "500".into()),
            ("major".into(), "16".into()),
            ("engine_edition".into(), "3".into()),
        ]
        .into(),
    }
}

pub fn pool() -> NativeCounterSet {
    let mut sample = sample(MSSQL_CPU_POOL_KIND, MSSQL_CPU_POOL_OBJECT, "2");
    sample.properties.extend([
        ("host_logical_processors".into(), "64".into()),
        ("statistics_started_without_offset".into(), "2020-01-01T05:00:00.0030000".into()),
    ]);
    sample.counters.push(NativeCounterSample {
        key: "total_cpu_usage_ms".into(),
        native_name: "total_cpu_usage_ms".into(),
        native_object: MSSQL_CPU_POOL_OBJECT.into(),
        native_instance: Some("2".into()),
        native_type: None,
        value: MeasurementValue::count(9_007_199_254_740_993),
        unit: CounterUnit::Milliseconds,
        nature: CounterNature::Cumulative,
        scope: MeasurementScope::Server,
        reset: ResetMarker::Unknown,
    });
    sample
}
