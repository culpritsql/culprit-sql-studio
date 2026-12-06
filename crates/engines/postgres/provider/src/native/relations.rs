//! Bind the owner-decoded table counters to the archive and scan carrier.
use super::*;
use culprit_model::{
    MeasurementScope, ResetMarker,
    native_counters::{
        CounterNature, CounterUnit, MeasurementValue, NativeCounterSample, NativeCounterSet, counter_number,
    },
};
use culprit_postgres_knowledge::catalog_scan::{RelationUnit, RelationValue, decode_table};

pub(crate) fn table(row: &Row, database_oid: &str) -> Result<NativeCounterSet> {
    let source = decode_table(row, database_oid)?;
    let counters = source
        .counters
        .into_iter()
        .map(|counter| NativeCounterSample {
            key: counter.name.into(),
            value: match counter.value {
                RelationValue::Count(value) => MeasurementValue::Integer(value.to_string()),
                RelationValue::Real(value) => MeasurementValue::Real(value),
            },
            unit: match counter.unit {
                RelationUnit::Count => CounterUnit::Count,
                RelationUnit::Bytes => CounterUnit::Bytes,
                RelationUnit::Milliseconds => CounterUnit::Milliseconds,
            },
            nature: if counter.cumulative { CounterNature::Cumulative } else { CounterNature::Gauge },
            scope: MeasurementScope::Database,
            reset: ResetMarker::Unknown,
            native_object: counter.object.into(),
            native_name: counter.name.into(),
            native_instance: None,
            native_type: None,
        })
        .collect();
    let set = NativeCounterSet {
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        identity: source.identity,
        scope: MeasurementScope::Database,
        counters,
        properties: source.properties,
    };
    set.is_valid().then_some(set).ok_or_else(invalid)
}

pub(crate) fn project(r: &NativeCounterSet) -> culprit_model::catalog::TableStat {
    culprit_postgres_knowledge::catalog_scan::project_table(&r.properties, |name| counter_number(r, name))
}
