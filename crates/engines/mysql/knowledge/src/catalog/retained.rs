//! Native catalog identity, allowlisted attributes and observed gauges.

use super::{CatalogRow, IndexPart, Kind};
use crate::invalid;
use culprit_model::{
    Counter, MeasurementScope, NativeIdentity, Result,
    catalog::{CatalogEvidence, NativeCatalogDefinition},
    native_counters::{CounterUnit, NativeCounterSample},
};
use std::collections::BTreeMap;

/// The property with the columns of an index, see `IndexPart`.
pub(super) const INDEX_PARTS: &str = "columns";

impl Kind {
    /// Select only the native columns declared for this recipe. Keep the original text spelling
    /// in identity parts and display properties, and derive gauges from the exact typed values.
    pub fn retained_row(
        self,
        database: &str,
        row: &CatalogRow,
        column: impl Fn(&str) -> Result<Option<String>>,
    ) -> Result<CatalogEvidence> {
        if !row.valid_for(self) {
            return Err(invalid());
        }
        let keys: &[&str] = match self {
            Self::Tables => &["name"],
            Self::Objects => &["name", "routine_type"],
            Self::Indexes | Self::Statistics => &["table_name", "index_name"],
            Self::Columns => &["table_name", "name"],
            Self::Histograms => &["table_name", "column_name"],
            Self::ForeignKeys => &["table_name", "name", "column_name"],
            Self::Checks | Self::Triggers => &["table_name", "name"],
            Self::Partitions => &["table_name", "name", "subpartition_name"],
            Self::Sequences => &["name"],
        };
        let mut properties = BTreeMap::new();
        for &name in self.properties() {
            if let Some(value) = column(name)? {
                properties.insert(name.into(), value);
            }
        }
        if let CatalogRow::Index { columns, .. } = row {
            let parts: Vec<&IndexPart> = columns.iter().map(|(part, _)| part).collect();
            properties.insert(INDEX_PARTS.into(), serde_json::to_string(&parts).map_err(|_| invalid())?);
        }
        let identity_parts = keys.iter().map(|key| column(key)).collect::<Result<Vec<_>>>()?;
        if identity_parts.iter().all(Option::is_none) {
            return Err(invalid());
        }
        let identity = NativeIdentity::new(serde_json::to_string(&identity_parts).map_err(|_| invalid())?)
            .qualified("schema", database);
        let catalog = NativeCatalogDefinition {
            identity,
            object_type: self.object_type().into(),
            properties,
            definition: None,
            predicate: None,
            digests: Default::default(),
        };
        Ok(match self {
            Self::Tables | Self::Indexes | Self::Statistics | Self::Histograms | Self::Sequences => {
                catalog.measured(MeasurementScope::Database, self.counters(row))
            }
            Self::Columns | Self::ForeignKeys | Self::Checks | Self::Objects | Self::Triggers | Self::Partitions => {
                CatalogEvidence::Definition(Box::new(catalog))
            }
        })
    }

    pub fn object_type(self) -> &'static str {
        match self {
            Self::Tables => "table",
            Self::Indexes => "index",
            Self::Columns => "column",
            Self::ForeignKeys => "foreign-key-column",
            Self::Checks => "check-constraint",
            Self::Objects => "routine",
            Self::Triggers => "trigger",
            Self::Partitions => "partition",
            Self::Statistics => "index-statistics",
            Self::Histograms => "column-histogram",
            Self::Sequences => "auto-increment",
        }
    }

    fn properties(self) -> &'static [&'static str] {
        match self {
            Self::Tables => &["name", "engine", "table_type", "has_pk"],
            Self::Columns => &["table_name", "name", "data_type", "nullable", "extra", "ordinal", "collation_name"],
            Self::Indexes | Self::Statistics => &["table_name", "index_name", "non_unique", "index_type", "visible"],
            Self::ForeignKeys => &[
                "table_name",
                "name",
                "column_name",
                "ref_schema",
                "ref_table",
                "ref_column",
                "delete_rule",
                "update_rule",
                "ordinal",
            ],
            Self::Checks => &["table_name", "name"],
            Self::Objects => {
                &["name", "routine_type", "data_type", "security_type", "is_deterministic", "sql_data_access"]
            }
            Self::Triggers => &["table_name", "name", "event", "timing", "action_order"],
            Self::Partitions => {
                &["table_name", "name", "subpartition_name", "method", "subpartition_method", "ordinal"]
            }
            Self::Sequences => &["name", "table_name", "column_type", "step"],
            Self::Histograms => &["schema_name", "table_name", "column_name", "kind"],
        }
    }
    fn counters(self, row: &CatalogRow) -> Vec<NativeCounterSample> {
        use CatalogRow::*;
        let gauge = |key: &str, value: Counter, unit, name: &str| {
            NativeCounterSample::gauge(key, value.get(), unit, MeasurementScope::Database, self.source(), name)
        };
        let samples: Vec<(&str, Option<Counter>, CounterUnit)> = match row {
            Table { row_estimate, data_bytes, index_bytes, .. } => vec![
                ("row_estimate", *row_estimate, CounterUnit::Count),
                ("data_bytes", *data_bytes, CounterUnit::Bytes),
                ("index_bytes", *index_bytes, CounterUnit::Bytes),
            ],
            Index { columns, .. } => {
                let of_part = |(part, cardinality): &(IndexPart, Option<Counter>)| {
                    let key = format!("cardinality_{}", part.ordinal);
                    Some(gauge(&key, (*cardinality)?, CounterUnit::Count, "cardinality"))
                };
                return columns.iter().filter_map(of_part).collect();
            }
            AutoIncrement { next_value, .. } => vec![("next_value", Some(*next_value), CounterUnit::Count)],
            Histogram { buckets, .. } => vec![("buckets", *buckets, CounterUnit::Count)],
            _ => Vec::new(),
        };
        samples.into_iter().filter_map(|(name, value, unit)| Some(gauge(name, value?, unit, name))).collect()
    }
}
