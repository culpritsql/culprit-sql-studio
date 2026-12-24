//! The CPU time of the server's process.
use crate::resources::processor::{MSSQL_PROCESS_CPU_COUNTERS, MSSQL_PROCESS_CPU_KIND, MSSQL_PROCESS_CPU_OBJECT};
use culprit_model::native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet};
use culprit_model::plan::digest;
use culprit_model::runtime_measurement::MeasurementValue;
use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};

pub fn original() -> (NativeReadContext, NativeCounterSet) {
    let owner = SharedResourceIdentity {
        engine: crate::ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("native-machine"),
        native: NativeIdentity::new("native-instance"),
    };
    let epoch = digest(b"original-process");
    let context = NativeReadContext {
        target: CollectionTarget::Shared(owner.clone()),
        partition: SourcePartition::InstanceLocal { member: Some(owner.clone()), epoch: Some(epoch.clone()) },
        observed_from: "2020-01-01T11:59:59Z".into(),
        observed_until: "2020-01-01T12:00:01Z".into(),
        database_writable: None,
    };
    let sample = NativeCounterSet {
        identity: NativeIdentity::new("42")
            .qualified("kind", MSSQL_PROCESS_CPU_KIND)
            .qualified("native_object", MSSQL_PROCESS_CPU_OBJECT)
            .qualified("instance_id", owner.telemetry_id().unwrap())
            .qualified("instance_epoch", &epoch),
        scope: culprit_model::MeasurementScope::Server,
        counters: MSSQL_PROCESS_CPU_COUNTERS
            .into_iter()
            .zip([9_007_199_254_740_993, 0])
            .map(|(name, value)| NativeCounterSample {
                key: name.into(),
                value: MeasurementValue::count(value),
                unit: CounterUnit::Milliseconds,
                nature: CounterNature::Cumulative,
                scope: culprit_model::MeasurementScope::Server,
                reset: culprit_model::time::ResetMarker::Generation(epoch.clone()),
                native_object: MSSQL_PROCESS_CPU_OBJECT.into(),
                native_name: name.into(),
                native_instance: None,
                native_type: None,
            })
            .collect(),
        ratios: vec![],
        ratio_gaps: vec![],
        properties: [
            ("observed_at".into(), "2020-01-01T12:00:00Z".into()),
            ("started_at_ticks".into(), "100".into()),
            ("sample_ms_ticks".into(), "500".into()),
        ]
        .into(),
    };
    (context, sample)
}
