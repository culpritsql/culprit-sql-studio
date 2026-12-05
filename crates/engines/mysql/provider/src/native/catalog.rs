//! Allowlisted catalog projections. Defaults, histogram values and stored program bodies are never metadata.
use super::*;
use crate::connect::Flavor;
use culprit_core::{MeasurementScope, telemetry::*};
use culprit_model::Counter;
use culprit_mysql_knowledge::catalog::CatalogRow;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug)]
pub(crate) enum Kind {
    Tables,
    Indexes,
    Columns,
    ForeignKeys,
    Checks,
    Objects,
    Triggers,
    Partitions,
    Statistics,
    Histograms,
    Sequences,
}
impl Kind {
    pub(crate) fn dataset(self) -> SnapshotDataset {
        match self {
            Self::Tables => SnapshotDataset::Tables,
            Self::Indexes => SnapshotDataset::Indexes,
            Self::Columns => SnapshotDataset::Columns,
            Self::ForeignKeys => SnapshotDataset::ForeignKeys,
            Self::Checks => SnapshotDataset::CheckConstraints,
            Self::Objects => SnapshotDataset::Objects,
            Self::Triggers => SnapshotDataset::Triggers,
            Self::Partitions => SnapshotDataset::Partitions,
            Self::Statistics | Self::Histograms => SnapshotDataset::Statistics,
            Self::Sequences => SnapshotDataset::Sequences,
        }
    }
    fn declaration(self) -> culprit_mysql_knowledge::catalog::Kind {
        use culprit_mysql_knowledge::catalog::Kind as Declared;
        match self {
            Self::Tables => Declared::Tables,
            Self::Indexes => Declared::Indexes,
            Self::Columns => Declared::Columns,
            Self::ForeignKeys => Declared::ForeignKeys,
            Self::Checks => Declared::Checks,
            Self::Objects => Declared::Objects,
            Self::Triggers => Declared::Triggers,
            Self::Partitions => Declared::Partitions,
            Self::Statistics => Declared::Statistics,
            Self::Histograms => Declared::Histograms,
            Self::Sequences => Declared::Sequences,
        }
    }

    pub(crate) fn source(self) -> &'static str {
        self.declaration().source()
    }
    fn object_type(self) -> &'static str {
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
    pub(crate) fn query(self, flavor: Flavor, version: &str, limit: usize) -> String {
        self.declaration().query(flavor.declaration(), version, limit)
    }
    pub(crate) fn decode_declared(self, row: &Rec) -> Result<CatalogRow> {
        use CatalogRow::*;
        let text = |name| super::text(row, name);
        let optional = |name| row.native_text(name);
        let count = |name| row.unsigned(name).map(|value| value.map(Counter::new));
        let required = |name| integer(row, name).map(Counter::new);
        let ordinal = |name| u32::try_from(integer(row, name)?).map_err(|_| invalid());
        let optional_flag = |name, yes: &str, no: &str| {
            optional(name)?
                .map(|value| match value.as_str() {
                    value if value == yes => Ok(true),
                    value if value == no => Ok(false),
                    _ => Err(invalid()),
                })
                .transpose()
        };
        let decoded = match self {
            Self::Tables => Table {
                name: text("name")?,
                engine: optional("engine")?,
                row_estimate: count("row_estimate")?,
                data_bytes: count("data_bytes")?,
                index_bytes: count("index_bytes")?,
                has_pk: optional_flag("has_pk", "1", "0")?,
            },
            Self::Indexes | Self::Statistics => IndexColumn {
                table: text("table_name")?,
                index: text("index_name")?,
                ordinal: ordinal("seq")?,
                column: optional("column_name")?,
                descending: optional_flag("collation", "D", "A")?,
                unique: !super::flag(row, "non_unique")?,
                visible: optional_flag("visible", "YES", "NO")?,
                prefix_length: count("sub_part")?,
                cardinality: count("cardinality")?,
                index_type: text("index_type")?,
            },
            Self::Columns => Column {
                table: text("table_name")?,
                name: text("name")?,
                ordinal: ordinal("ordinal")?,
                data_type: text("data_type")?,
                nullable: optional_flag("nullable", "YES", "NO")?.ok_or_else(invalid)?,
                extra: optional("extra")?,
                collation: optional("collation_name")?,
            },
            Self::ForeignKeys => ForeignKey {
                table: text("table_name")?,
                name: text("name")?,
                ordinal: ordinal("ordinal")?,
                column: text("column_name")?,
                parent_schema: text("ref_schema")?,
                parent_table: text("ref_table")?,
                parent_column: text("ref_column")?,
                delete_rule: optional("delete_rule")?,
                update_rule: optional("update_rule")?,
            },
            Self::Checks => CheckConstraint { table: text("table_name")?, name: text("name")? },
            Self::Objects => Routine {
                name: text("name")?,
                routine_type: text("routine_type")?,
                data_type: optional("data_type")?,
                security_type: optional("security_type")?,
                deterministic: optional_flag("is_deterministic", "YES", "NO")?,
                sql_data_access: optional("sql_data_access")?,
            },
            Self::Triggers => Trigger {
                table: text("table_name")?,
                name: text("name")?,
                event: text("event")?,
                timing: text("timing")?,
                order: count("action_order")?
                    .map(|value| u32::try_from(value.get()).map_err(|_| invalid()))
                    .transpose()?,
            },
            Self::Partitions => Partition {
                table: text("table_name")?,
                name: text("name")?,
                subpartition: optional("subpartition_name")?,
                method: optional("method")?,
                subpartition_method: optional("subpartition_method")?,
                ordinal: ordinal("ordinal")?,
                row_estimate: count("row_estimate")?,
                data_bytes: count("data_bytes")?,
                index_bytes: count("index_bytes")?,
            },
            Self::Histograms => Histogram {
                table: text("table_name")?,
                column: text("column_name")?,
                histogram_kind: optional("kind")?,
                buckets: count("buckets")?,
            },
            Self::Sequences => AutoIncrement {
                table: text("table_name")?,
                name: text("name")?,
                column_type: text("column_type")?,
                next_value: required("next_value")?,
                step: required("step")?,
            },
        };
        decoded.valid_for(self.declaration()).then_some(decoded).ok_or_else(invalid)
    }
    pub(crate) fn decode(self, row: &Rec, database: &str) -> Result<TelemetryRecord> {
        let declared = self.decode_declared(row)?;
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
            if let Some(value) = row.native_text(name)? {
                properties.insert(name.into(), value);
            }
        }
        let identity_parts = keys.iter().map(|key| row.native_text(key)).collect::<Result<Vec<_>>>()?;
        if identity_parts.iter().all(Option::is_none) {
            return Err(invalid());
        }
        let identity = NativeIdentity::new(serde_json::to_string(&identity_parts).map_err(|_| invalid())?)
            .qualified("schema", database);
        let definition = NativeCatalogDefinition {
            identity: identity.clone(),
            object_type: self.object_type().into(),
            properties,
            definition: None,
            predicate: None,
        };
        if matches!(self, Self::Tables | Self::Indexes | Self::Statistics | Self::Histograms | Self::Sequences) {
            let counters = self.counters(&declared);
            let record = NativeCatalogCounters {
                catalog: definition,
                counters: NativeCounterSet {
                    ratios: Vec::new(),
                    ratio_gaps: Vec::new(),
                    identity,
                    scope: MeasurementScope::Database,
                    counters,
                    properties: BTreeMap::from([("object_type".into(), self.object_type().into())]),
                },
            };
            if !record.is_valid() {
                return Err(invalid());
            }
            Ok(TelemetryRecord::Operational(culprit_core::Observation::sample(
                self.source(),
                record.catalog.key()?,
                culprit_core::ObservationBody::CatalogCounters(Box::new(record)),
            )))
        } else {
            Ok(TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(
                self.source().into(),
                ObjectDefinitionFact::NativeCatalog(Box::new(definition)),
            )?))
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

pub(crate) use culprit_mysql_knowledge::catalog::{
    AUTO_INCREMENT_QUERY, columns_query, foreign_keys_query, tables_query,
};
pub(crate) fn indexes_query(flavor: Flavor, version: &str, expressions: bool) -> String {
    culprit_mysql_knowledge::catalog::indexes_query(flavor.declaration(), version, expressions)
}
pub(crate) fn histogram_query(flavor: Flavor) -> String {
    culprit_mysql_knowledge::catalog::histogram_query(flavor.declaration())
}
