//! Retained DocDB table and index interpretation for one authenticated database and node.
use super::{OriginalRelation, project_archived_index, project_archived_table};
use crate::family::retained_catalog::Relations;
use culprit_model::{catalog::NativeCatalogCounters, native_counters::counter_number};
use culprit_protocol::{ProjectedCatalog as Projection, ProjectedCatalogRow as Row};
use std::collections::{BTreeMap, BTreeSet};

type Relation = (String, String, String);

#[derive(Default)]
pub struct Archive {
    pub relations: Relations,
    legacy: Option<LegacyTables>,
}

/// Older table captures omitted the primary-key flag. Only the complete index catalog
/// for the same selected database can fill it in. An explicit false remains authoritative.
struct LegacyTables {
    input: u16,
    projection: Projection,
    missing: BTreeMap<usize, Relation>,
    keys: Option<BTreeSet<Relation>>,
}

impl Archive {
    pub fn tables<'a>(
        &mut self,
        input: u16,
        rows: impl IntoIterator<Item = Option<&'a NativeCatalogCounters>>,
    ) -> Option<Projection> {
        let mut missing = BTreeMap::new();
        let positions = rows.into_iter().enumerate().map(|(position, row)| row.map(|native| (position, native)));
        let projection = Projection::from_rows(positions, |(position, native)| {
            let def = &native.catalog;
            if def.object_type != OriginalRelation::Table.object_type()
                || !matches!(
                    def.properties.get("has_pk").map(String::as_str),
                    None | Some("true" | "false" | "t" | "f")
                )
            {
                return None;
            }
            let projected =
                project_archived_table(&def.properties, counter_number(&native.counters, "estimated-rows"))?;
            let table = projected.table;
            if table.schema.is_empty() {
                return None;
            }
            if !projected.recorded_primary_key {
                missing.insert(position, (def.identity.id.clone(), table.schema.clone(), table.name.clone()));
            }
            Some(Row::Table(Box::new(table)))
        });
        if missing.is_empty() {
            return Some(projection);
        }
        self.legacy = Some(LegacyTables { input, projection, missing, keys: None });
        None
    }

    pub fn indexes<'a>(&mut self, rows: impl IntoIterator<Item = Option<&'a NativeCatalogCounters>>) -> Projection {
        let mut keys = BTreeSet::new();
        let projected = self.relations.indexes(rows, |native, filter, names| {
            let def = &native.catalog;
            if def.object_type != OriginalRelation::Index.object_type()
                || !matches!(def.properties.get("primary").map(String::as_str), Some("true" | "false" | "t" | "f"))
            {
                return None;
            }
            let oid = def.properties.get("relation_oid")?;
            let index = project_archived_index(&def.properties, oid, filter, names)?;
            if index.is_primary_key && self.legacy.is_some() {
                keys.insert((oid.clone(), index.schema.clone(), index.table.clone()));
            }
            Some(index)
        });
        if let Some(legacy) = &mut self.legacy {
            legacy.keys = projected.complete.then_some(keys);
        }
        projected
    }

    pub fn finish_legacy_tables(self) -> Option<(u16, Projection)> {
        let LegacyTables { input, mut projection, missing, keys } = self.legacy?;
        projection.complete &= keys.is_some();
        projection.rows.retain_mut(|(positions, row)| {
            let Row::Table(table) = row else {
                return false;
            };
            let Some(identity) = positions.first().and_then(|position| missing.get(position)) else {
                return true;
            };
            let Some(keys) = &keys else {
                return false;
            };
            table.has_primary_key = keys.contains(identity);
            true
        });
        Some((input, projection))
    }
}

#[cfg(test)]
mod tests {
    use super::{Archive, NativeCatalogCounters, Row};
    use culprit_model::{
        MeasurementScope, NativeIdentity, catalog::NativeCatalogDefinition, native_counters::NativeCounterSet,
    };

    fn relation(kind: &str, values: &[(&str, &str)]) -> NativeCatalogCounters {
        let identity = NativeIdentity::new("17").qualified("node", "first");
        NativeCatalogCounters {
            catalog: NativeCatalogDefinition {
                object_type: kind.into(),
                identity: identity.clone(),
                properties: values.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect(),
                definition: None,
                predicate: None,
            },
            counters: NativeCounterSet {
                identity,
                scope: MeasurementScope::Database,
                properties: Default::default(),
                counters: Vec::new(),
                ratios: Vec::new(),
                ratio_gaps: Vec::new(),
            },
        }
    }

    #[test]
    fn a_table_requires_its_own_primary_key_flag() {
        for missing in [None, Some(""), Some("unknown")] {
            let mut table = relation("docdb-table", &[("name", "invoices"), ("schema_name", "sales")]);
            if let Some(value) = missing {
                table.catalog.properties.insert("has_pk".into(), value.into());
            }
            assert!(super::project_archived_table(&table.catalog.properties, None).is_none());
        }
    }

    fn recorded_index(schema: &str) -> NativeCatalogCounters {
        relation(
            "docdb-index",
            &[
                ("relation_oid", "17"),
                ("table_name", "invoices"),
                ("schema_name", schema),
                ("name", "pk"),
                ("primary", "true"),
                ("unique", "true"),
                ("ready", "true"),
                ("valid", "true"),
                ("key_numbers", "0"),
                ("key_count", "1"),
                ("attribute_count", "1"),
                ("options", "0"),
                ("expression_md5", "recorded"),
            ],
        )
    }

    #[test]
    fn archived_indexes_require_their_recorded_key_shape_and_flags() {
        let mut archive = Archive::default();
        for field in ["options", "key_count", "attribute_count", "primary", "unique", "ready", "valid"] {
            let mut row = recorded_index("sales");
            let projected = archive.indexes([Some(&row)]);
            assert!(projected.complete && projected.rows.len() == 1);
            assert!(row.catalog.properties.remove(field).is_some());
            let rejected = archive.indexes([Some(&row)]);
            assert!(!rejected.complete && rejected.rows.is_empty(), "{field}");
            row.catalog.properties.insert(field.into(), "invalid".into());
            let invalid = archive.indexes([Some(&row)]);
            assert!(!invalid.complete && invalid.rows.is_empty(), "{field}");
        }
    }

    #[test]
    fn legacy_tables_require_complete_index_evidence_and_never_override_a_recorded_flag() {
        let old = relation("docdb-table", &[("name", "invoices"), ("schema_name", "sales")]);
        let current = relation("docdb-table", &[("name", "invoices"), ("schema_name", "other"), ("has_pk", "false")]);
        let primary = |schema: &str| {
            relation(
                "docdb-index",
                &[
                    ("relation_oid", "17"),
                    ("table_name", "invoices"),
                    ("schema_name", schema),
                    ("name", "pk"),
                    ("primary", "true"),
                    ("key_numbers", "0"),
                    ("key_count", "1"),
                    ("expression_md5", "recorded"),
                ],
            )
        };
        let sales = primary("sales");
        let other = primary("other");
        for complete in [true, false] {
            let mut archive = Archive::default();
            assert!(archive.tables(7, [Some(&old), Some(&current)]).is_none());
            assert_eq!(archive.indexes([Some(&sales), complete.then_some(&other)]).complete, complete);
            let (input, table_projection) = archive.finish_legacy_tables().unwrap();
            assert_eq!(input, 7);
            assert_eq!(table_projection.complete, complete);
            let (positions, Row::Table(table)) = table_projection.rows.last().unwrap() else { panic!("current table") };
            assert_eq!(positions, &[1]);
            assert!(!table.has_primary_key);
            if complete {
                let (positions, Row::Table(table)) = &table_projection.rows[0] else { panic!("legacy table") };
                assert_eq!(positions, &[0]);
                assert!(table.has_primary_key);
            } else {
                assert_eq!(table_projection.rows.len(), 1);
            }
        }
    }
}
