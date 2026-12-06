//! Allowlisted catalog projections. Defaults, histogram values and stored program bodies are never metadata.
use super::*;
use crate::connect::Flavor;
use culprit_core::telemetry::SnapshotDataset;
use culprit_model::Counter;
use culprit_mysql_knowledge::catalog::{CatalogRow, RetainedCatalogRow};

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
    pub(crate) fn query(self, flavor: Flavor, version: &str, limit: usize) -> String {
        self.declaration().query(flavor, version, limit)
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
    pub(crate) fn retained(self, row: &Rec, database: &str) -> Result<RetainedCatalogRow> {
        let declared = self.decode_declared(row)?;
        self.declaration().retained_row(database, &declared, |column| row.native_text(column))
    }
}

pub(crate) use culprit_mysql_knowledge::catalog::{
    AUTO_INCREMENT_QUERY, columns_query, foreign_keys_query, tables_query,
};
pub(crate) fn indexes_query(flavor: Flavor, version: &str, expressions: bool) -> String {
    culprit_mysql_knowledge::catalog::indexes_query(flavor, version, expressions)
}
pub(crate) fn histogram_query(flavor: Flavor) -> String {
    culprit_mysql_knowledge::catalog::histogram_query(flavor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::{Observation, ObservationBody, read_adapter::bind_mysql_catalog, telemetry::*};
    use culprit_model::native_counters::MeasurementValue;
    use mysql_async::Value;

    #[test]
    fn retained_catalog_binding_keeps_qualified_identity_and_exact_non_null_gauges() {
        let row = Rec::from_values(vec![
            ("name", "orders".into()),
            ("engine", "InnoDB".into()),
            ("row_estimate", 9_007_199_254_740_993_u64.into()),
            ("data_bytes", 0_u64.into()),
            ("index_bytes", Value::NULL),
            ("has_pk", "1".into()),
            ("table_type", "BASE TABLE".into()),
        ]);
        let native = Kind::Tables.retained(&row, "warehouse").unwrap();
        let identity = NativeIdentity::new(r#"["orders"]"#).qualified("schema", "warehouse");
        assert_eq!(native.identity, identity);
        assert_eq!(native.properties.get("has_pk").map(String::as_str), Some("1"));
        let record = bind_mysql_catalog(native).unwrap();
        assert!(record.is_valid());
        let TelemetryRecord::Operational(Observation { body: ObservationBody::CatalogCounters(bound), .. }) = record
        else {
            panic!("expected native catalog counters")
        };
        assert_eq!(bound.catalog.identity, identity);
        let counters = &bound.counters.counters;
        assert_eq!(counters.len(), 2);
        assert_eq!(counters[0].value, MeasurementValue::Integer("9007199254740993".into()));
        assert_eq!(counters[1].value, MeasurementValue::Integer("0".into()));
    }

    #[test]
    fn retained_routine_binding_keeps_native_namespaces_without_definition_text() {
        let bind = |routine_type| {
            let row = Rec::from_values(vec![
                ("name", "summarize_orders".into()),
                ("routine_type", Value::from(routine_type)),
                ("data_type", Value::NULL),
                ("security_type", "INVOKER".into()),
                ("is_deterministic", "YES".into()),
                ("sql_data_access", "READS SQL DATA".into()),
                ("routine_definition", "SELECT 12".into()),
            ]);
            let native = Kind::Objects.retained(&row, "warehouse").unwrap();
            assert!(native.counters.is_none());
            let TelemetryRecord::ObjectDefinition(record) = bind_mysql_catalog(native).unwrap() else {
                panic!("expected native routine definition metadata")
            };
            let ObjectDefinitionFact::NativeCatalog(catalog) = record.fact else {
                panic!("expected native catalog identity")
            };
            assert!(catalog.definition.is_none());
            assert!(!catalog.properties.contains_key("routine_definition"));
            record.key
        };
        assert_ne!(bind("PROCEDURE"), bind("FUNCTION"));
    }
}
