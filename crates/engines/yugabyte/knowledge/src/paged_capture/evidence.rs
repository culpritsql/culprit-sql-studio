//! Node qualification and counter provenance for YSQL catalog and plan-cache observations.
use super::{PLAN_CACHE, PageHeader, PageRead, PageRow, RetainedPlanRow, SchemaRead};
use crate::{catalog_scan::OriginalRelation, reads::native::invalid};
use culprit_model::{
    MeasurementScope, NativeIdentity, Result,
    catalog::{CatalogEvidence, NativeCatalogDefinition},
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    runtime_measurement::MeasurementValue,
};
use culprit_protocol::CatalogDefinitionKind;
use std::collections::BTreeMap;

impl PageHeader {
    pub fn source(&self) -> String {
        match self.read {
            PageRead::Statements | PageRead::Definitions => self.read.source().into(),
            _ => format!("ysql-{}-{}", self.read.source(), self.node),
        }
    }

    pub fn catalog(&self, row: PageRow) -> Result<CatalogEvidence> {
        let (mut catalog, estimate, with_counters) = match (self.read, row) {
            (PageRead::Schema(SchemaRead::Catalog(kind)), PageRow::Catalog(observed, row)) if kind == observed => {
                let definition = row.bind(kind, &self.database_oid.to_string())?;
                (definition, None, kind == CatalogDefinitionKind::Statistics)
            }
            (PageRead::Schema(read), PageRow::Relation(row))
                if matches!(
                    (read, row.relation),
                    (SchemaRead::Tables, OriginalRelation::Table) | (SchemaRead::Indexes, OriginalRelation::Index)
                ) =>
            {
                let definition = NativeCatalogDefinition {
                    identity: row.identity,
                    object_type: row.relation.object_type().into(),
                    properties: row.properties,
                    definition: None,
                    predicate: None,
                };
                (definition, row.estimate, true)
            }
            _ => return Err(invalid()),
        };
        if catalog.identity.qualifiers.get("database_oid") != Some(&self.database_oid.to_string())
            || catalog.identity.qualifiers.get("node").is_some_and(|node| node != &self.node)
        {
            return Err(invalid());
        }
        catalog.identity.qualifiers.insert("node".into(), self.node.clone());
        if !with_counters {
            return Ok(CatalogEvidence::Definition(Box::new(catalog)));
        }
        Ok(catalog.measured(MeasurementScope::Node, measurements(estimate)))
    }
}

fn measurements(estimate: Option<f64>) -> Vec<NativeCounterSample> {
    estimate
        .into_iter()
        .map(|value| NativeCounterSample {
            value: MeasurementValue::Real(value),
            ..NativeCounterSample::gauge(
                "estimated-rows",
                0,
                CounterUnit::Count,
                MeasurementScope::Node,
                "pg_class",
                "reltuples",
            )
        })
        .collect()
}

impl RetainedPlanRow {
    pub fn native_properties() -> BTreeMap<String, String> {
        BTreeMap::from([("cache".into(), PLAN_CACHE.into())])
    }

    pub fn lifetime_counters(&self, id: &str, node: &str) -> NativeCounterSet {
        NativeCounterSet {
            ratios: Vec::new(),
            ratio_gaps: Vec::new(),
            identity: NativeIdentity::new(id).qualified("node", node),
            scope: MeasurementScope::Node,
            counters: self.counters.clone(),
            properties: BTreeMap::from([("cache-lifetime".into(), "independent".into())]),
        }
    }
}
