//! Allowlisted catalog projections. Defaults, histogram values and stored program bodies are never metadata.
use super::*;
pub use crate::catalog::Kind;
use crate::catalog::{CatalogRow, IndexPart, NO_TABLE};
use crate::reads::Flavor;
use culprit_model::Counter;
use culprit_model::catalog::CatalogEvidence;

fn count(row: &Rec, name: &str) -> Result<Option<Counter>> {
    row.unsigned(name).map(|value| value.map(Counter::new))
}

fn ordinal(row: &Rec, name: &str) -> Result<u32> {
    u32::try_from(integer(row, name)?).map_err(|_| invalid())
}

fn optional_flag(row: &Rec, name: &str, yes: &str, no: &str) -> Result<Option<bool>> {
    row.native_text(name)?
        .map(|value| match value.as_str() {
            value if value == yes => Ok(true),
            value if value == no => Ok(false),
            _ => Err(invalid()),
        })
        .transpose()
}

/// What the rows of one index say, one for each of its columns.
fn decode_index(kind: Kind, rows: &[Rec]) -> Result<CatalogRow> {
    let first = rows.first().ok_or_else(invalid)?;
    // If MySQL 8 couldn't open the table, the numbers of the other columns are 0.
    let has_estimates = first.unsigned("cardinality")? != Some(NO_TABLE);
    let columns = rows.iter().map(|row| {
        for of_index in ["table_name", "index_name", "non_unique", "index_type", "visible"] {
            if row.native_text(of_index)? != first.native_text(of_index)? {
                return Err(invalid());
            }
        }
        let part = IndexPart {
            ordinal: ordinal(row, "seq")?,
            column: row.native_text("column_name")?,
            descending: optional_flag(row, "collation", "D", "A")?,
            prefix_length: count(row, "sub_part")?,
        };
        Ok((part, count(row, "cardinality")?.filter(|_| has_estimates)))
    });
    let index = CatalogRow::Index {
        table: super::text(first, "table_name")?,
        index: super::text(first, "index_name")?,
        unique: !super::flag(first, "non_unique")?,
        visible: optional_flag(first, "visible", "YES", "NO")?,
        index_type: super::text(first, "index_type")?,
        columns: columns.collect::<Result<_>>()?,
    };
    index.valid_for(kind).then_some(index).ok_or_else(invalid)
}

/// What the only row of an object says. An index has several, see `decode_index`.
pub fn decode_declared(kind: Kind, row: &Rec) -> Result<CatalogRow> {
    use CatalogRow::*;
    let text = |name| super::text(row, name);
    let optional = |name| row.native_text(name);
    let count = |name| count(row, name);
    let required = |name| integer(row, name).map(Counter::new);
    let ordinal = |name| ordinal(row, name);
    let optional_flag = |name, yes, no| optional_flag(row, name, yes, no);
    let decoded = match kind {
        Kind::Tables => Table {
            name: text("name")?,
            engine: optional("engine")?,
            row_estimate: count("row_estimate")?,
            data_bytes: count("data_bytes")?,
            index_bytes: count("index_bytes")?,
            has_pk: optional_flag("has_pk", "1", "0")?,
        },
        Kind::Indexes | Kind::Statistics => return Err(invalid()),
        Kind::Columns => Column {
            table: text("table_name")?,
            name: text("name")?,
            ordinal: ordinal("ordinal")?,
            data_type: text("data_type")?,
            nullable: optional_flag("nullable", "YES", "NO")?.ok_or_else(invalid)?,
            extra: optional("extra")?,
            collation: optional("collation_name")?,
        },
        Kind::ForeignKeys => ForeignKey {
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
        Kind::Checks => CheckConstraint { table: text("table_name")?, name: text("name")? },
        Kind::Objects => Routine {
            name: text("name")?,
            routine_type: text("routine_type")?,
            data_type: optional("data_type")?,
            security_type: optional("security_type")?,
            deterministic: optional_flag("is_deterministic", "YES", "NO")?,
            sql_data_access: optional("sql_data_access")?,
        },
        Kind::Triggers => Trigger {
            table: text("table_name")?,
            name: text("name")?,
            event: text("event")?,
            timing: text("timing")?,
            order: count("action_order")?.map(|value| u32::try_from(value.get()).map_err(|_| invalid())).transpose()?,
        },
        Kind::Partitions => Partition {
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
        Kind::Histograms => Histogram {
            table: text("table_name")?,
            column: text("column_name")?,
            histogram_kind: optional("kind")?,
            buckets: count("buckets")?,
        },
        Kind::Sequences => AutoIncrement {
            table: text("table_name")?,
            name: text("name")?,
            column_type: text("column_type")?,
            next_value: required("next_value")?,
            step: required("step")?,
        },
    };
    decoded.valid_for(kind).then_some(decoded).ok_or_else(invalid)
}

/// The table that a row of the server is about. Next to the next number of a column, its schema stands in front of it.
pub(crate) fn table_of(kind: Kind, row: &Rec, database: &str) -> Result<String> {
    let name = super::text(row, if kind == Kind::Tables { "name" } else { "table_name" })?;
    if kind != Kind::Sequences {
        return Ok(name);
    }
    let table = name.strip_prefix(database).and_then(|name| name.strip_prefix('.')).ok_or_else(invalid)?;
    Ok(table.to_owned())
}

/// The table that this row only names, because the server couldn't open it.
pub(crate) fn unopened(kind: Kind, row: &Rec, database: &str) -> Result<Option<String>> {
    let has_no_numbers = || {
        let says = |name, number| Ok::<_, Error>(row.unsigned(name)? == Some(number));
        Ok::<_, Error>(says("row_estimate", NO_TABLE)? && says("data_bytes", 0)?)
    };
    match kind {
        Kind::Tables if row.native_text("engine")?.is_none() || has_no_numbers()? => super::text(row, "name").map(Some),
        Kind::Partitions if has_no_numbers()? => super::text(row, "table_name").map(Some),
        Kind::Sequences => match (row.native_text("unopened")?, row.native_text("next_value")?) {
            (None, Some(_)) => Ok(None),
            (Some(table), _) => Ok(Some(table)),
            // Each table of the list has a next number, so MySQL didn't open one without.
            (None, None) => table_of(kind, row, database).map(Some),
        },
        _ => Ok(None),
    }
}

/// `rows` are all that the server has about one object.
pub fn retained(kind: Kind, rows: &[Rec], database: &str) -> Result<CatalogEvidence> {
    let (declared, row) = match rows {
        [first, ..] if kind.joins_rows() => (decode_index(kind, rows)?, first),
        [row] => (decode_declared(kind, row)?, row),
        _ => return Err(invalid()),
    };
    kind.retained_row(database, &declared, |column| row.native_text(column))
}

pub use crate::catalog::{
    HeldTables, auto_increment_query, columns_query, foreign_keys_query, index_definitions_query, tables_query,
};
pub fn histogram_query(flavor: Flavor) -> String {
    crate::catalog::histogram_query(flavor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::session::Value;
    use culprit_model::identity::NativeIdentity;
    use culprit_model::native_counters::MeasurementValue;

    #[test]
    fn catalog_decoder_keeps_qualified_identity_and_exact_non_null_gauges() {
        let row = Rec::from_values(vec![
            ("name", "orders".into()),
            ("engine", "InnoDB".into()),
            ("row_estimate", 9_007_199_254_740_993_u64.into()),
            ("data_bytes", 0_u64.into()),
            ("index_bytes", Value::Null),
            ("has_pk", "1".into()),
            ("table_type", "BASE TABLE".into()),
        ]);
        let CatalogEvidence::Counters(native) = retained(Kind::Tables, &[row], "warehouse").unwrap() else {
            panic!("table measurements")
        };
        let identity = NativeIdentity::new(r#"["orders"]"#).qualified("schema", "warehouse");
        assert_eq!(native.catalog.identity, identity);
        assert_eq!(native.counters.identity, identity);
        assert_eq!(native.catalog.properties.get("has_pk").map(String::as_str), Some("1"));
        let counters = &native.counters.counters;
        assert_eq!(counters.len(), 2);
        assert_eq!(counters[0].value, MeasurementValue::count(9_007_199_254_740_993));
        assert_eq!(counters[1].value, MeasurementValue::count(0));
    }

    /// MySQL 8 gives a table that it couldn't open the largest number of rows and no bytes. A full table with an estimate like
    /// that, or an empty one, isn't such a table.
    #[test]
    fn only_a_table_with_the_largest_number_of_rows_and_no_bytes_was_not_opened() {
        for (rows, bytes, was_opened) in
            [(NO_TABLE, 0_u64, false), (NO_TABLE, 16_384, true), (0, 0, true), (12, 16_384, true)]
        {
            let row = Rec::from_values(vec![
                ("name", "orders".into()),
                ("table_name", "orders".into()),
                ("engine", "InnoDB".into()),
                ("row_estimate", rows.into()),
                ("data_bytes", bytes.into()),
            ]);
            for kind in [Kind::Tables, Kind::Partitions] {
                let named = unopened(kind, &row, "shop").unwrap();
                assert_eq!(named.is_none(), was_opened, "{kind:?} with {rows} rows and {bytes} bytes: {named:?}");
            }
        }
    }

    #[test]
    fn routine_decoder_keeps_native_namespaces_without_definition_text() {
        let bind = |routine_type| {
            let row = Rec::from_values(vec![
                ("name", "summarize_orders".into()),
                ("routine_type", Value::from(routine_type)),
                ("data_type", Value::Null),
                ("security_type", "INVOKER".into()),
                ("is_deterministic", "YES".into()),
                ("sql_data_access", "READS SQL DATA".into()),
                ("routine_definition", "SELECT 12".into()),
            ]);
            let CatalogEvidence::Definition(native) = retained(Kind::Objects, &[row], "warehouse").unwrap() else {
                panic!("routine metadata")
            };
            assert!(!native.properties.contains_key("routine_definition"));
            native.identity
        };
        assert_ne!(bind("PROCEDURE"), bind("FUNCTION"));
    }
}
