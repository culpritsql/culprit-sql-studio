//! Exact signed sequence capacity, read once by either consumer. A missing last value remains unknown.
use super::*;
use culprit_model::{
    MeasurementScope,
    catalog::{NativeCatalogCounters, NativeCatalogDefinition},
    native_counters::NativeCounterSet,
};
use std::collections::BTreeMap;
pub(crate) fn decode(row: &Row) -> Result<NativeCatalogCounters> {
    let source = culprit_postgres_knowledge::catalog_scan::decode_sequence(row)?;
    let identity = source.identity;
    let properties = source.properties;
    let catalog = NativeCatalogDefinition {
        identity: identity.clone(),
        object_type: "sequence".into(),
        properties,
        definition: None,
        predicate: None,
    };
    let counters = NativeCounterSet {
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        identity,
        scope: MeasurementScope::Database,
        counters: vec![],
        properties: BTreeMap::from([("native_source".into(), "pg_sequences".into())]),
    };
    let reading = NativeCatalogCounters { catalog, counters };
    if !reading.is_valid() {
        return Err(invalid());
    }
    Ok(reading)
}
