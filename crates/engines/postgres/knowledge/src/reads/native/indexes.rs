//! One index relation and decoder for scans and telemetry; background reads never deparse user expressions.
use super::*;
use crate::catalog_scan::{self, IndexEvidence};
use culprit_model::{
    GrammarProfile, MeasurementScope, ResetMarker,
    catalog::{
        CatalogExpression, IndexStat, MAX_CATALOG_EXPRESSION_BYTES, NativeCatalogCounters, NativeCatalogDefinition,
    },
    measurement::CounterUnit,
    native_counters::{CounterNature, NativeCounterSample, NativeCounterSet},
    plan::{DefinitionPayload, PayloadUnavailable},
};
use std::collections::BTreeMap;

pub struct IndexReading {
    pub native: NativeCatalogCounters,
    pub portable: IndexStat,
}
fn expression(raw: Option<String>, present: bool, grammar: &GrammarProfile) -> Option<CatalogExpression> {
    if let Some(raw) = raw {
        Some(CatalogExpression::sql_for_grammar(&raw, grammar, MAX_CATALOG_EXPRESSION_BYTES))
    } else if present {
        Some(CatalogExpression {
            native_sha256: None,
            payload: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        })
    } else {
        None
    }
}
pub fn decode(row: Row, database_oid: Option<&str>, grammar: &GrammarProfile) -> Result<IndexReading> {
    let IndexEvidence {
        identity,
        properties,
        digests,
        definition,
        predicate,
        has_predicate,
        scans,
        counted_since,
        estimated_bytes,
        index_name,
    } = catalog_scan::decode_index(&row, database_oid)?;
    let catalog = NativeCatalogDefinition {
        identity: identity.clone(),
        object_type: "pg_index".into(),
        properties,
        definition: expression(definition, true, grammar),
        predicate: expression(predicate, has_predicate, grammar),
        digests,
    };
    let mut counters = vec![];
    for (column, unit, count) in
        [("idx_scan", CounterUnit::Count, scans), ("estimated_bytes", CounterUnit::Bytes, estimated_bytes)]
    {
        if let Some(value) = count {
            let mut sample = NativeCounterSample::gauge(
                column,
                value,
                unit,
                MeasurementScope::Database,
                "pg_stat_user_indexes",
                column,
            );
            if column == "idx_scan" {
                sample.nature = CounterNature::Cumulative;
                sample.reset = counted_since.clone().map_or(ResetMarker::Unknown, ResetMarker::At);
            }
            counters.push(sample);
        }
    }
    let stats = NativeCounterSet {
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        identity,
        scope: MeasurementScope::Database,
        counters,
        properties: BTreeMap::from([
            ("index_name".into(), index_name),
            ("size_basis".into(), "catalog-estimate".into()),
        ]),
    };
    let native = NativeCatalogCounters { catalog, counters: stats };
    if !native.is_valid() {
        return Err(invalid());
    }
    Ok(IndexReading { native, portable: catalog_scan::project_index(&row) })
}
