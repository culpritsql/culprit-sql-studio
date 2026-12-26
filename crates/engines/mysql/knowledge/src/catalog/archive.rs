//! Interpret a retained native catalog using the same table engines, index parts,
//! collations and delete rules as live collection. Positions always refer to the
//! original input, even when a group is sorted into column order.
use super::{Kind, TableEngines, apply_mixed_collations, delete_rule, index_key_part};
use crate::{auto_increment, label};
use culprit_model::{
    catalog::{
        ColumnInfo, ForeignKey, IndexStat, NativeCatalogCounters, NativeCatalogDefinition, TableStat, TableStorage,
    },
    native_counters::counter_number,
};
use culprit_protocol::{ProjectedCatalog as Projection, ProjectedCatalogRow as Row, synthesis_catalog::CatalogPolicy};
use std::collections::BTreeMap;

/// Neither the captures nor `information_schema` have a number that a new database or table of the same name doesn't get.
pub const POLICY: CatalogPolicy =
    CatalogPolicy { requires_local_owner_without_incarnation: false, shares_cluster_catalog: false, numbers: None };

impl Kind {
    pub(crate) fn owns(self, row: &NativeCatalogDefinition, database: &str) -> bool {
        row.object_type == self.object_type()
            && row.identity.qualifiers.get("schema").is_some_and(|schema| schema == database)
    }
}

fn required<'a>(row: &'a NativeCatalogDefinition, key: &str) -> Option<&'a str> {
    row.properties.get(key).map(String::as_str).filter(|value| label(value))
}

impl TableEngines {
    pub fn project_dataset<'a, D>(
        &mut self,
        dataset: &culprit_protocol::DatasetFields<D>,
        database: &str,
        points: impl Iterator<Item = Option<&'a NativeCatalogCounters>>,
        definitions: impl Iterator<Item = Option<&'a NativeCatalogDefinition>>,
    ) -> Projection {
        use culprit_protocol::DatasetFields;
        match dataset {
            DatasetFields::Tables => self.project_tables(database, points),
            DatasetFields::Indexes => {
                self.project_indexes(database, points.map(|row| row.map(|native| &native.catalog)))
            }
            DatasetFields::Columns => columns(database, definitions),
            DatasetFields::ForeignKeys => foreign_keys(database, definitions),
            DatasetFields::CheckConstraints => checks(database, definitions),
            DatasetFields::Sequences => sequences(database, points),
            _ => Projection { rows: Vec::new(), complete: false },
        }
    }

    pub fn project_tables<'a>(
        &mut self,
        database: &str,
        rows: impl IntoIterator<Item = Option<&'a NativeCatalogCounters>>,
    ) -> Projection {
        Projection::from_rows(rows, |native| {
            let row = &native.catalog;
            if !Kind::Tables.owns(row, database) {
                return None;
            }
            let name = required(row, "name")?.to_owned();
            let has_primary_key = match required(row, "has_pk")? {
                "1" | "true" | "YES" => true,
                "0" | "false" | "NO" => false,
                _ => return None,
            };
            let engine_name = row.properties.get("engine").map(String::as_str).unwrap_or_default();
            self.record(&name, engine_name);
            let data = counter_number(&native.counters, "data_bytes");
            let idx_bytes = counter_number(&native.counters, "index_bytes");
            let storage = (!engine_name.is_empty())
                .then(|| TableStorage { options: vec![format!("engine={engine_name}")], ..Default::default() });
            Some(Row::Table(Box::new(TableStat {
                schema: database.to_owned(),
                name,
                kind: None,
                definition: None,
                rows: counter_number(&native.counters, "row_estimate"),
                total_bytes: match (data, idx_bytes) {
                    (None, None) => None,
                    (d, i) => Some(d.unwrap_or(0.0) + i.unwrap_or(0.0)),
                },
                data_bytes: data,
                index_bytes: idx_bytes,
                in_row_bytes: None,
                lob_bytes: None,
                overflow_bytes: None,
                has_primary_key,
                is_heap: None,
                seq_scans: None,
                seq_rows_read: None,
                index_scans: None,
                inserts: None,
                updates: None,
                deletes: None,
                dead_rows: None,
                modifications_since_analyze: None,
                last_vacuum: None,
                last_analyze: None,
                forwarded_records: None,
                forwarded_fetches: None,
                xid_age: None,
                storage,
                partition_of: None,
                counters_since: None,
            })))
        })
    }

    pub fn project_indexes<'a>(
        &self,
        database: &str,
        rows: impl IntoIterator<Item = Option<&'a NativeCatalogDefinition>>,
    ) -> Projection {
        grouped(database, rows, Kind::Indexes, "index_name", "seq", |table, name, parts| {
            let first = parts.first()?.row;
            if !agree(parts, &["non_unique", "index_type", "visible"]) {
                return None;
            }
            let unique = match required(first, "non_unique")? {
                "0" => true,
                "1" => false,
                _ => return None,
            };
            let primary_key = name.eq_ignore_ascii_case("PRIMARY");
            let clustered = self.is_clustered(table, primary_key);
            let cols = parts.iter().map(|part| part.index_key(name)).collect::<Option<Vec<_>>>()?;
            Some(Row::Index(Box::new(IndexStat {
                filter_facts: None,
                schema: database.to_owned(),
                table: table.to_owned(),
                name: name.to_owned(),
                kind: required(first, "index_type")?.to_ascii_lowercase(),
                columns: cols,
                include: Vec::new(),
                filter: None,
                is_unique: unique,
                is_primary_key: primary_key,
                is_exclusion: false,
                is_clustered: clustered,
                is_disabled: first.properties.get("visible").is_some_and(|v| v.eq_ignore_ascii_case("NO")),
                state: None,
                maintained: Some(true),
                has_statistics: None,
                size_bytes: None,
                reads: None,
                writes: None,
                seeks: None,
                scans: None,
                lookups: None,
                last_read: None,
                definition: None,
                created_at_latest: None,
                unread_days: None,
                partition_of: None,
                opclasses: None,
                counters_since: None,
            })))
        })
    }
}

pub fn columns<'a>(database: &str, rows: impl IntoIterator<Item = Option<&'a NativeCatalogDefinition>>) -> Projection {
    let mut positions = Vec::new();
    let mut columns = Vec::new();
    let mut collations = Vec::new();
    let mut complete = true;
    for (position, row) in rows.into_iter().enumerate() {
        let Some(row) = row.filter(|row| Kind::Columns.owns(row, database)) else {
            complete = false;
            continue;
        };
        let Some(column) = column(database, row) else {
            complete = false;
            continue;
        };
        positions.push(vec![position]);
        collations.push(row.properties.get("collation_name").map(String::as_str));
        columns.push(column);
    }
    apply_mixed_collations(&mut columns, &collations);
    let rows = positions.into_iter().zip(columns.into_iter().map(Row::Column)).collect();
    Projection { rows, complete }
}

fn column(database: &str, row: &NativeCatalogDefinition) -> Option<ColumnInfo> {
    let ordinal = required(row, "ordinal")?.parse::<u32>().ok().filter(|n| *n > 0)?;
    let nullable = match required(row, "nullable")? {
        "YES" => true,
        "NO" => false,
        _ => return None,
    };
    Some(ColumnInfo {
        schema: database.to_owned(),
        table: required(row, "table_name")?.to_owned(),
        name: required(row, "name")?.to_owned(),
        data_type: required(row, "data_type")?.to_owned(),
        nullable,
        default: None,
        generated: row
            .properties
            .get("extra")
            .is_some_and(|extra| extra.to_ascii_lowercase().contains("auto_increment")),
        ordinal,
    })
}

pub fn checks<'a>(database: &str, rows: impl IntoIterator<Item = Option<&'a NativeCatalogDefinition>>) -> Projection {
    Projection::from_rows(rows, |row| {
        if !Kind::Checks.owns(row, database) {
            return None;
        }
        Some(Row::ConstraintName {
            schema: database.to_owned(),
            table: required(row, "table_name")?.to_owned(),
            name: required(row, "name")?.to_owned(),
        })
    })
}

pub fn sequences<'a>(database: &str, rows: impl IntoIterator<Item = Option<&'a NativeCatalogCounters>>) -> Projection {
    Projection::from_rows(rows, |native| {
        let row = &native.catalog;
        if !Kind::Sequences.owns(row, database) {
            return None;
        }
        let current = native.counters.counters.iter().find(|c| c.key == "next_value")?.value.integer()?;
        let step = required(row, "step")?;
        step.parse::<u64>().ok().filter(|n| *n > 0)?;
        auto_increment::capacity(
            required(row, "name")?.to_owned(),
            Some(required(row, "table_name")?.to_owned()),
            required(row, "column_type")?,
            current.to_string(),
            step.to_owned(),
        )
        .map(Row::Sequence)
    })
}

pub fn foreign_keys<'a>(
    database: &str,
    rows: impl IntoIterator<Item = Option<&'a NativeCatalogDefinition>>,
) -> Projection {
    grouped(database, rows, Kind::ForeignKeys, "name", "ordinal", |table, name, parts| {
        let first = parts.first()?.row;
        if !agree(parts, &["ref_schema", "ref_table", "delete_rule", "update_rule"]) {
            return None;
        }
        let names =
            |key| parts.iter().map(|part| required(part.row, key).map(str::to_owned)).collect::<Option<Vec<_>>>();
        Some(Row::ForeignKey(ForeignKey {
            name: name.to_owned(),
            schema: database.to_owned(),
            table: table.to_owned(),
            columns: names("column_name")?,
            ref_schema: required(first, "ref_schema")?.to_owned(),
            ref_table: required(first, "ref_table")?.to_owned(),
            ref_columns: names("ref_column")?,
            delete_rule: delete_rule(first.properties.get("delete_rule").map(String::as_str)),
        }))
    })
}

struct Part<'a> {
    ordinal: u32,
    position: usize,
    row: &'a NativeCatalogDefinition,
}

impl Part<'_> {
    fn index_key(&self, name: &str) -> Option<String> {
        let props = &self.row.properties;
        let prefix = props.get("sub_part").map(|text| text.parse::<u64>()).transpose().ok()?;
        Some(index_key_part(
            props.get("column_name").map(String::as_str),
            None,
            prefix,
            props.get("collation").map(String::as_str),
            &format!("(expr:{name}:{})", self.ordinal),
        ))
    }
}

fn agree(parts: &[Part<'_>], keys: &[&str]) -> bool {
    parts
        .windows(2)
        .all(|pair| keys.iter().all(|&key| pair[0].row.properties.get(key) == pair[1].row.properties.get(key)))
}

fn grouped<'a>(
    database: &str,
    rows: impl IntoIterator<Item = Option<&'a NativeCatalogDefinition>>,
    kind: Kind,
    name_key: &str,
    ordinal_key: &str,
    project: impl Fn(&str, &str, &[Part<'a>]) -> Option<Row>,
) -> Projection {
    let mut groups = BTreeMap::<(&str, &str), Vec<Part<'a>>>::new();
    let mut output = Projection { rows: Vec::new(), complete: true };
    for (position, row) in rows.into_iter().enumerate() {
        let Some(row) = row.filter(|row| kind.owns(row, database)) else {
            output.complete = false;
            continue;
        };
        let (Some(table), Some(name)) = (required(row, "table_name"), required(row, name_key)) else {
            output.complete = false;
            continue;
        };
        let ordinal = required(row, ordinal_key).and_then(|value| value.parse().ok()).unwrap_or_default();
        groups.entry((table, name)).or_default().push(Part { ordinal, position, row });
    }
    for ((table, name), mut parts) in groups {
        parts.sort_by_key(|part| part.ordinal);
        if !parts.iter().enumerate().all(|(index, part)| part.ordinal as usize == index + 1) {
            output.complete = false;
            continue;
        }
        let Some(row) = project(table, name, &parts) else {
            output.complete = false;
            continue;
        };
        output.rows.push((parts.iter().map(|part| part.position).collect(), row));
    }
    output
}

#[cfg(test)]
mod tests {
    use super::{Kind, NativeCatalogDefinition, Row, TableEngines, foreign_keys, sequences};
    use crate::catalog::CatalogRow;
    use culprit_model::{Counter, NativeIdentity, native_counters::MeasurementValue};

    fn definition(kind: Kind, values: &[(&str, &str)]) -> NativeCatalogDefinition {
        NativeCatalogDefinition {
            identity: NativeIdentity::new("source-row").qualified("schema", "sales"),
            object_type: kind.object_type().into(),
            properties: values.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect(),
            definition: None,
            predicate: None,
            digests: Default::default(),
        }
    }

    fn index(seq: &str, column: &str) -> NativeCatalogDefinition {
        definition(
            Kind::Indexes,
            &[
                ("table_name", "invoices"),
                ("index_name", "PRIMARY"),
                ("column_name", column),
                ("seq", seq),
                ("index_type", "BTREE"),
                ("non_unique", "0"),
            ],
        )
    }

    #[test]
    fn original_positions_follow_sorted_index_parts_and_only_observed_storage_proves_clustering() {
        let mut engines = TableEngines::default();
        let first = index("1", "company");
        let mut second = index("2", "id");
        second.properties.insert("collation".into(), "D".into());
        let positions = [Some(&second), Some(&first)];
        let before = engines.project_indexes("sales", positions);
        let [(_, Row::Index(unproven))] = before.rows.as_slice() else { panic!("full key") };
        assert!(!unproven.is_clustered);
        engines.record("invoices", "InnoDB");
        let projected = engines.project_indexes("sales", positions);
        assert!(projected.complete);
        let [(receipts, Row::Index(primary))] = projected.rows.as_slice() else { panic!("full key") };
        assert_eq!(receipts, &[1, 0]);
        assert_eq!(primary.columns, ["company", "id DESC"]);
        assert!(primary.is_primary_key && primary.is_clustered && primary.is_unique);
        assert!(!engines.project_indexes("archive", positions).complete);
    }

    #[test]
    fn gaps_duplicates_and_inconsistent_parent_rows_cannot_prove_a_key() {
        let engines = TableEngines::default();
        let first = index("1", "company");
        for bad in [index("1", "id"), index("3", "id")] {
            let projected = engines.project_indexes("sales", [Some(&first), Some(&bad)]);
            assert!(!projected.complete && projected.rows.is_empty());
        }
        let fk = |ordinal: &str, column: &str, parent: &str| {
            definition(
                Kind::ForeignKeys,
                &[
                    ("table_name", "invoices"),
                    ("name", "fk_customer"),
                    ("ordinal", ordinal),
                    ("column_name", column),
                    ("ref_schema", "sales"),
                    ("ref_table", parent),
                    ("ref_column", column),
                    ("delete_rule", "CASCADE"),
                ],
            )
        };
        let first = fk("1", "company", "customers");
        let mut second = fk("2", "id", "customers");
        let projected = foreign_keys("sales", [Some(&second), Some(&first)]);
        let [(receipts, Row::ForeignKey(key))] = projected.rows.as_slice() else { panic!("full foreign key") };
        assert_eq!(receipts, &[1, 0]);
        assert_eq!(key.ref_columns, ["company", "id"]);
        assert_eq!(key.delete_rule.as_deref(), Some("CASCADE"));
        second.properties.insert("ref_table".into(), "staff".into());
        let invalid = foreign_keys("sales", [Some(&first), Some(&second)]);
        assert!(!invalid.complete && invalid.rows.is_empty());
    }

    #[test]
    fn archived_allocation_uses_the_producer_integer_even_beyond_float_precision() {
        let row = CatalogRow::AutoIncrement {
            table: "invoices".into(),
            name: "invoices.id".into(),
            column_type: "bigint unsigned".into(),
            step: Counter::new(1),
            next_value: Counter::new(u64::MAX),
        };
        let retained = Kind::Sequences
            .retained_row("sales", &row, |name| {
                Ok(Some(
                    match name {
                        "name" => "invoices.id",
                        "table_name" => "invoices",
                        "column_type" => "bigint unsigned",
                        "step" => "1",
                        _ => panic!("unexpected property"),
                    }
                    .into(),
                ))
            })
            .unwrap();
        let culprit_model::catalog::CatalogEvidence::Counters(mut sample) = retained else {
            panic!("native sequence measurement")
        };
        let projected = sequences("sales", [Some(sample.as_ref())]);
        let [(_, Row::Sequence(value))] = projected.rows.as_slice() else { panic!("allocation") };
        assert_eq!(value.current, u64::MAX.to_string());
        sample.counters.counters[0].value = MeasurementValue::Real(0.5);
        let invalid = sequences("sales", [Some(sample.as_ref())]);
        assert!(!invalid.complete && invalid.rows.is_empty());
    }
}
