//! Native catalog identity, allowlisted attributes and observed gauges.

use super::{CatalogRow, Kind};
use culprit_model::{
    Counter, MeasurementScope, NativeIdentity, Result,
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
};
use culprit_protocol::CollectionStop;
use std::collections::BTreeMap;

pub struct RetainedCatalogRow {
    pub kind: Kind,
    pub identity: NativeIdentity,
    pub properties: BTreeMap<String, String>,
    pub counters: Option<NativeCounterSet>,
}

impl Kind {
    /// Select only the native columns declared for this recipe. Keep the original text spelling
    /// in identity parts and display properties, and derive gauges from the exact typed values.
    pub fn retained_row(
        self,
        database: &str,
        row: &CatalogRow,
        column: impl Fn(&str) -> Result<Option<String>>,
    ) -> Result<RetainedCatalogRow> {
        if !row.valid_for(self) {
            return Err(invalid());
        }
        let keys: &[&str] = match self {
            Self::Tables => &["name"],
            Self::Objects => &["name", "routine_type"],
            Self::Indexes | Self::Statistics => &["table_name", "index_name", "seq"],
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
        let identity_parts = keys.iter().map(|key| column(key)).collect::<Result<Vec<_>>>()?;
        if identity_parts.iter().all(Option::is_none) {
            return Err(invalid());
        }
        let identity = NativeIdentity::new(serde_json::to_string(&identity_parts).map_err(|_| invalid())?)
            .qualified("schema", database);
        let counters =
            matches!(self, Self::Tables | Self::Indexes | Self::Statistics | Self::Histograms | Self::Sequences).then(
                || NativeCounterSet {
                    ratios: Vec::new(),
                    ratio_gaps: Vec::new(),
                    identity: identity.clone(),
                    scope: MeasurementScope::Database,
                    counters: self.counters(row),
                    properties: BTreeMap::from([("object_type".into(), self.object_type().into())]),
                },
            );
        Ok(RetainedCatalogRow { kind: self, identity, properties, counters })
    }

    pub fn object_type(self) -> &'static str {
        match self {
            Self::Tables => "table",
            Self::Indexes => "index-column",
            Self::Columns => "column",
            Self::ForeignKeys => "foreign-key-column",
            Self::Checks => "check-constraint",
            Self::Objects => "routine",
            Self::Triggers => "trigger",
            Self::Partitions => "partition",
            Self::Statistics => "index-column-statistics",
            Self::Histograms => "column-histogram",
            Self::Sequences => "auto-increment",
        }
    }

    fn properties(self) -> &'static [&'static str] {
        match self {
            Self::Tables => &["name", "engine", "table_type", "has_pk"],
            Self::Columns => &["table_name", "name", "data_type", "nullable", "extra", "ordinal", "collation_name"],
            Self::Indexes | Self::Statistics => &[
                "table_name",
                "index_name",
                "non_unique",
                "seq",
                "column_name",
                "collation",
                "sub_part",
                "index_type",
                "visible",
            ],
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
        let samples: Vec<(&str, Option<Counter>, CounterUnit)> = match row {
            Table { row_estimate, data_bytes, index_bytes, .. } => vec![
                ("row_estimate", *row_estimate, CounterUnit::Count),
                ("data_bytes", *data_bytes, CounterUnit::Bytes),
                ("index_bytes", *index_bytes, CounterUnit::Bytes),
            ],
            IndexColumn { cardinality, .. } => vec![("cardinality", *cardinality, CounterUnit::Count)],
            AutoIncrement { next_value, .. } => vec![("next_value", Some(*next_value), CounterUnit::Count)],
            Histogram { buckets, .. } => vec![("buckets", *buckets, CounterUnit::Count)],
            _ => Vec::new(),
        };
        samples
            .into_iter()
            .filter_map(|(name, value, unit)| {
                Some(NativeCounterSample::gauge(
                    name,
                    value?.get(),
                    unit,
                    MeasurementScope::Database,
                    self.source(),
                    name,
                ))
            })
            .collect()
    }
}

fn invalid() -> culprit_model::Error {
    culprit_model::locate_error!(CollectionStop::InvalidPage.error())
}
