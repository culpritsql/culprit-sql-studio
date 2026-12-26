//! A scheduler as the server reports it, for the tests of those who read it.
use super::MSSQL_SCHEDULER_FIELDS;
use crate::resources::{MSSQL_SCHEDULER_OBJECT, native_fields::MssqlNativeFieldKind};
use culprit_model::{
    MeasurementScope, NativeIdentity,
    native_counters::{NativeCounterSample, NativeCounterSet},
    runtime_measurement::MeasurementValue,
    time::ResetMarker,
};
use std::collections::BTreeMap;

/// A visible online scheduler at which so many tasks wait for a worker. Everything else is 0.
pub fn with_waiting(id: u32, tasks: u64) -> NativeCounterSet {
    let mut sample = NativeCounterSet {
        identity: NativeIdentity::new(id.to_string()).qualified("native_object", MSSQL_SCHEDULER_OBJECT),
        scope: MeasurementScope::Server,
        counters: vec![],
        properties: BTreeMap::new(),
        ratios: vec![],
        ratio_gaps: vec![],
    };
    for field in MSSQL_SCHEDULER_FIELDS {
        let text = match (field.kind, field.name) {
            (MssqlNativeFieldKind::Identity, _) => continue,
            (MssqlNativeFieldKind::Counter { unit, nature }, name) => {
                sample.counters.push(NativeCounterSample {
                    key: name.into(),
                    value: MeasurementValue::count(if name == "work_queue_count" { tasks } else { 0 }),
                    unit,
                    nature,
                    scope: MeasurementScope::Server,
                    reset: ResetMarker::Unknown,
                    native_object: MSSQL_SCHEDULER_OBJECT.into(),
                    native_name: name.into(),
                    native_instance: None,
                    native_type: None,
                });
                continue;
            }
            (MssqlNativeFieldKind::TextProperty, _) => "VISIBLE ONLINE",
            (_, "is_online") => "1",
            _ => "0",
        };
        sample.properties.insert(field.name.into(), text.into());
    }
    sample
}
