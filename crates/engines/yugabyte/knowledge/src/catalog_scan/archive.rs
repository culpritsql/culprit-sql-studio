//! Retained DocDB table and index interpretation for one authenticated database and node.
use super::{DocdbIndex, NodeReads, OriginalRelation, project_archived_index, project_archived_table};
use crate::family::retained_catalog::Relations;
use culprit_model::{
    catalog::{IndexStat, NativeCatalogCounters, TableStat},
    native_counters::{NativeCounterSet, counter_number},
};
use culprit_protocol::{
    DatasetFields, ProjectedCatalog as Projection, ProjectedCatalogRow as Row, WithOwn,
    own_rows::FactOwner,
    saved_catalog::{CatalogRead, CatalogUse},
};

pub type RecordedIndex = WithOwn<IndexStat, Option<DocdbIndex>>;

#[derive(Default)]
pub struct Archive {
    pub relations: Relations,
}

impl Archive {
    pub fn project_dataset<Own: FactOwner>(
        &mut self,
        read: &CatalogRead<'_, Own>,
    ) -> Projection<TableStat, RecordedIndex> {
        let originals: Vec<_> = read.measured().collect();
        self.project(read).with_own_indexes(|position, index| {
            let original = originals.get(position).copied().flatten()?;
            DocdbIndex::recorded(&original.catalog.properties, index)
        })
    }

    fn project<Own: FactOwner>(&mut self, read: &CatalogRead<'_, Own>) -> Projection {
        match read.dataset {
            DatasetFields::Tables => Self::tables(read.measured()),
            DatasetFields::Indexes => self.indexes(read.used, read.measured()),
            DatasetFields::Columns => self.relations.columns(read.used, read.definitions()),
            DatasetFields::ForeignKeys => crate::family::retained_catalog::foreign_keys(read.definitions()),
            DatasetFields::CheckConstraints => {
                crate::family::retained_catalog::checks(read.definitions(), super::project_check_constraint)
            }
            _ => Projection { rows: Vec::new(), complete: false },
        }
    }

    pub fn tables<'a>(rows: impl IntoIterator<Item = Option<&'a NativeCatalogCounters>>) -> Projection {
        Projection::from_rows(rows, |native| {
            let def = &native.catalog;
            if def.object_type != OriginalRelation::Table.object_type() {
                return None;
            }
            let table = project_archived_table(&def.properties, counter_number(&native.counters, "estimated-rows"))?;
            Some(Row::Table(Box::new(table)))
        })
    }

    pub fn indexes<'a>(
        &self,
        used: CatalogUse,
        rows: impl IntoIterator<Item = Option<&'a NativeCatalogCounters>>,
    ) -> Projection {
        self.relations.indexes(used, rows, |native, texts, names| {
            let def = &native.catalog;
            if def.object_type != OriginalRelation::Index.object_type() {
                return None;
            }
            let oid = def.properties.get("relation_oid")?;
            project_archived_index(&def.properties, oid, texts, names, node_reads(&native.counters))
        })
    }
}

/// The name of the counter in a capture.
pub const INDEX_READS: &str = "idx_scan";

fn node_reads(recorded: &NativeCounterSet) -> Option<NodeReads> {
    let reads = recorded.counters.iter().find(|counter| counter.key == INDEX_READS)?;
    Some(NodeReads { count: reads.value.integer()?, since: reads.reset.at().map(str::to_owned) })
}

#[cfg(test)]
mod tests {
    use super::{
        Archive, CatalogUse, DocdbIndex, IndexStat, NativeCatalogCounters, NodeReads, Row, project_archived_index,
    };
    use crate::family::retained_catalog::{ColumnNames, IndexTexts};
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
                digests: Default::default(),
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
        let mut index = relation(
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
            ],
        );
        index.catalog.digests.insert("expressions".into(), "9e107d9d372bb6826bd81d3542a419d6".into());
        index
    }

    /// Only the node that runs a build lists it, so no read of one node proves that an index is left over.
    #[test]
    fn an_index_that_isnt_valid_is_unfinished_on_another_node() {
        use culprit_model::IndexState::MaybeBuilding;
        for (ready, valid, expected) in [
            ("true", "true", (false, None)),
            ("true", "false", (true, Some(MaybeBuilding))),
            ("false", "false", (true, Some(MaybeBuilding))),
        ] {
            let mut row = recorded_index("sales");
            row.catalog.properties.extend([("ready".into(), ready.into()), ("valid".into(), valid.into())]);
            let mut projected = Archive::default().indexes(CatalogUse::Judged, [Some(&row)]);
            let Some((_, Row::Index(index))) = projected.rows.pop() else { panic!("an index") };
            assert_eq!((index.is_disabled, index.state), expected, "ready {ready}, valid {valid}");
        }
    }

    /// Nothing can read an index before its build ends, so its zero says nothing.
    #[test]
    fn the_reads_of_a_recorded_index_are_those_of_its_node_since_it_started() {
        let since = "2026-05-01T00:00:00Z";
        let read = |valid: &str, at: Option<&str>| {
            let mut row = recorded_index("sales");
            row.catalog.properties.insert("valid".into(), valid.into());
            let reads = NodeReads { count: 0, since: at.map(str::to_owned) };
            row.counters.counters = crate::paged_capture::measurements(None, Some(reads));
            assert!(row.counters.counters[0].is_valid());
            let mut projected = Archive::default().indexes(CatalogUse::Judged, [Some(&row)]);
            let Some((_, Row::Index(index))) = projected.rows.pop() else { panic!("an index") };
            (index.reads, index.scans, index.counters_since)
        };
        assert_eq!(read("true", Some(since)), (Some(0.0), Some(0.0), Some(since.into())));
        assert_eq!(read("true", None), (Some(0.0), Some(0.0), None));
        assert_eq!(read("false", Some(since)), (None, None, None));
    }

    /// As a YugabyteDB 2026.1 node records these keys.
    #[test]
    fn a_recorded_index_says_which_of_its_columns_are_hashed() {
        let index = |keys: &[&str]| {
            let properties = recorded_index("sales").catalog.properties;
            let texts = IndexTexts { filter: None, expressions: Some("x".into()) };
            let known = Default::default();
            let names = ColumnNames::new(&known, CatalogUse::Judged);
            let index = project_archived_index(&properties, "17", texts, &names, None).unwrap();
            IndexStat { columns: keys.iter().map(|key| (*key).into()).collect(), ..index }
        };
        let hashed = |options: &str, keys: &[&str]| {
            let properties = [("options".to_owned(), options.to_owned())].into();
            DocdbIndex::recorded(&properties, &index(keys)).map(|own| own.hash_columns)
        };
        let named = |names: &[&str]| Some(names.iter().map(|name| (*name).to_owned()).collect::<Vec<_>>());
        for (options, keys, expected) in [
            ("4", &["id"][..], named(&["id"])),
            ("4 4 3", &["tenant", "id", "at DESC"], named(&["tenant", "id"])),
            ("3 0", &["at DESC", "id"], named(&[])),
            ("0 4", &["at", "id"], None),
            ("4 4", &["id"], None),
            ("x", &["id"], None),
        ] {
            assert_eq!(hashed(options, keys), expected, "{options}");
        }
        assert_eq!(DocdbIndex::recorded(&Default::default(), &index(&["id"])), None);
    }

    #[test]
    fn archived_indexes_require_their_recorded_key_shape_and_flags() {
        let archive = Archive::default();
        for field in ["options", "key_count", "attribute_count", "primary", "unique", "ready", "valid"] {
            let mut row = recorded_index("sales");
            let projected = archive.indexes(CatalogUse::Judged, [Some(&row)]);
            assert!(projected.complete && projected.rows.len() == 1);
            assert!(row.catalog.properties.remove(field).is_some());
            let rejected = archive.indexes(CatalogUse::Judged, [Some(&row)]);
            assert!(!rejected.complete && rejected.rows.is_empty(), "{field}");
            row.catalog.properties.insert(field.into(), "invalid".into());
            let invalid = archive.indexes(CatalogUse::Judged, [Some(&row)]);
            assert!(!invalid.complete && invalid.rows.is_empty(), "{field}");
        }
    }

    #[test]
    fn recorded_flags_are_authoritative_regardless_of_neighboring_index_receipts() {
        let missing = relation("docdb-table", &[("name", "invoices"), ("schema_name", "sales")]);
        let current = relation("docdb-table", &[("name", "invoices"), ("schema_name", "other"), ("has_pk", "false")]);
        let keyed = relation("docdb-table", &[("name", "processed"), ("schema_name", "sales"), ("has_pk", "true")]);
        let sales = recorded_index("sales");
        let other = recorded_index("other");
        for complete in [true, false] {
            let archive = Archive::default();
            assert_eq!(
                archive.indexes(CatalogUse::Judged, [Some(&sales), complete.then_some(&other)]).complete,
                complete
            );
            let projected = Archive::tables([Some(&missing), Some(&current), Some(&keyed)]);
            assert!(!projected.complete);
            let [(other_positions, Row::Table(other)), (keyed_positions, Row::Table(keyed))] = &projected.rows[..]
            else {
                panic!("only the two rows with their own recorded flags may be projected")
            };
            assert_eq!(other_positions, &[1]);
            assert!(!other.has_primary_key);
            assert_eq!(keyed_positions, &[2]);
            assert!(keyed.has_primary_key);
        }
    }
}
