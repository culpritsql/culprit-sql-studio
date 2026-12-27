//! PostgreSQL catalog interpretation after selection and original receipt validation.
use super::{project_archived_index, project_sequence, project_table};
use crate::{
    family::retained_catalog::{Relations, recorded_flag},
    timescale::managed_schema,
};
use culprit_model::{
    catalog::{IndexStat, NativeCatalogCounters, StatisticsInfo},
    native_counters::{NativeCounterSet, counter_number},
};
use culprit_protocol::{
    DatasetFields, ProjectedCatalog as Projection, ProjectedCatalogRow as Row,
    own_rows::FactOwner,
    saved_catalog::{CatalogRead, CatalogUse},
};
use std::collections::BTreeMap;

#[derive(Default)]
pub struct Archive {
    pub relations: Relations,
}

pub fn tables<'a>(rows: impl IntoIterator<Item = Option<&'a NativeCounterSet>>) -> Projection {
    Projection::from_records(rows, |set| {
        let table = project_table(&set.properties, |name| counter_number(set, name));
        if table.name.is_empty() || table.schema.is_empty() {
            return None;
        }
        let statistics = StatisticsInfo {
            schema: table.schema.clone(),
            table: table.name.clone(),
            name: table.name.clone(),
            last_updated: table.last_analyze.clone(),
            rows: table.rows,
            rows_sampled: None,
            modifications: table.modifications_since_analyze,
            auto_created: false,
        };
        Some([Row::Table(Box::new(table)), Row::Statistics(statistics)])
    })
}

pub fn sequences<'a>(rows: impl IntoIterator<Item = Option<&'a NativeCatalogCounters>>) -> Projection {
    Projection::from_rows(rows, |native| {
        if native.catalog.object_type != "sequence" {
            return None;
        }
        project_sequence(&native.catalog.properties).map(Row::Sequence)
    })
}

impl Archive {
    pub fn project_dataset<Own: FactOwner>(&mut self, read: &CatalogRead<'_, Own>) -> Projection {
        match read.dataset {
            DatasetFields::Tables => tables(read.counters()),
            DatasetFields::Indexes => self.indexes(read.used, read.measured()),
            DatasetFields::Sequences => sequences(read.measured()),
            DatasetFields::Columns => self.relations.columns(read.used, read.definitions()),
            DatasetFields::ForeignKeys => crate::family::retained_catalog::foreign_keys(read.definitions()),
            DatasetFields::CheckConstraints => {
                crate::family::retained_catalog::checks(read.definitions(), super::project_check_constraint)
            }
            _ => Projection { rows: Vec::new(), complete: false },
        }
    }

    pub fn indexes<'a>(
        &self,
        used: CatalogUse,
        rows: impl IntoIterator<Item = Option<&'a NativeCatalogCounters>>,
    ) -> Projection {
        self.relations.indexes(used, rows, |native, texts, names| {
            let def = &native.catalog;
            if def.object_type != "pg_index" {
                return None;
            }
            let table = def.identity.qualifiers.get("table_oid")?;
            let counter = |key: &str| counter_number(&native.counters, key);
            let mut index = project_archived_index(&def.properties, table, texts, names, counter)?;
            if counts_all_reads(&index, &def.properties) {
                let scans = native.counters.counters.iter().find(|counter| counter.key == "idx_scan");
                index.counters_since = scans.and_then(|scans| scans.reset.at()).map(str::to_owned);
            } else {
                (index.reads, index.scans) = (None, None);
            }
            Some(index)
        })
    }
}

/// TimescaleDB keeps the rows of a table in chunks that inherit from it. So nobody reads the table's own index, and the one
/// of a chunk only for as long as somebody asks for its days.
fn counts_all_reads(index: &IndexStat, properties: &BTreeMap<String, String>) -> bool {
    recorded_flag(properties, "table_has_children") == Some(false) && !managed_schema(&index.schema)
}

#[cfg(test)]
mod tests {
    use super::{Archive, CatalogUse, NativeCatalogCounters, NativeCounterSet, Row, tables};
    use culprit_model::{
        MeasurementScope, NativeIdentity, ResetMarker,
        catalog::NativeCatalogDefinition,
        native_counters::{CounterUnit, NativeCounterSample},
    };

    fn sample() -> NativeCounterSet {
        NativeCounterSet {
            identity: NativeIdentity::new("42").qualified("table_oid", "17"),
            scope: MeasurementScope::Database,
            properties: [("schema_name".into(), "sales".into()), ("table_name".into(), "invoices".into())].into(),
            counters: Vec::new(),
            ratios: Vec::new(),
            ratio_gaps: Vec::new(),
        }
    }

    #[test]
    fn one_original_supports_the_table_and_its_statistics_without_inventing_measurements() {
        let result = tables([None, Some(&sample())]);
        assert!(!result.complete);
        let [(first, Row::Table(table)), (second, Row::Statistics(stats))] = result.rows.as_slice() else {
            panic!("both rows")
        };
        assert_eq!(first, second);
        assert_eq!(first, &[1]);
        assert_eq!(stats.table, table.name);
        assert_eq!(stats.rows, None);
        assert_eq!(stats.modifications, None);
    }

    fn recorded_index() -> NativeCatalogCounters {
        NativeCatalogCounters {
            catalog: NativeCatalogDefinition {
                identity: sample().identity,
                object_type: "pg_index".into(),
                properties: [
                    ("schema_name".into(), "sales".into()),
                    ("table_name".into(), "invoices".into()),
                    ("index_name".into(), "by_total".into()),
                    ("native_keys".into(), "0".into()),
                    ("native_key_count".into(), "1".into()),
                    ("native_options".into(), "1".into()),
                    ("native_valid".into(), "t".into()),
                    ("indisready".into(), "t".into()),
                    ("indisprimary".into(), "f".into()),
                    ("indisexclusion".into(), "f".into()),
                    ("indisunique".into(), "f".into()),
                ]
                .into(),
                definition: None,
                predicate: None,
                digests: [("expressions".to_owned(), "9e107d9d372bb6826bd81d3542a419d6".into())].into(),
            },
            counters: sample(),
        }
    }

    #[test]
    fn archived_indexes_require_their_recorded_key_shape_and_flags() {
        let archive = Archive::default();
        for field in [
            "native_options",
            "native_key_count",
            "indisprimary",
            "indisexclusion",
            "indisunique",
            "indisready",
            "native_valid",
        ] {
            let mut row = recorded_index();
            let projected = archive.indexes(CatalogUse::Judged, [Some(&row)]);
            let [(_, Row::Index(index))] = &projected.rows[..] else { panic!("complete index") };
            assert!(projected.complete && index.columns[0].ends_with(" DESC"));
            assert!(row.catalog.properties.remove(field).is_some());
            let rejected = archive.indexes(CatalogUse::Judged, [Some(&row)]);
            assert!(!rejected.complete && rejected.rows.is_empty(), "{field}");
            row.catalog.properties.insert(field.into(), "invalid".into());
            let invalid = archive.indexes(CatalogUse::Judged, [Some(&row)]);
            assert!(!invalid.complete && invalid.rows.is_empty(), "{field}");
        }
    }

    /// A saved index says what the server knew about its build when it was read, as a live one does.
    #[test]
    fn a_saved_index_that_was_being_built_is_no_leftover() {
        use culprit_model::IndexState::{Building, MaybeBuilding};
        let read = |valid: &str, build: Option<&str>| {
            let mut row = recorded_index();
            row.catalog.properties.insert("native_valid".into(), valid.into());
            row.catalog.properties.extend(build.map(|build| ("build".into(), build.into())));
            let (scope, view) = (MeasurementScope::Database, "pg_stat_user_indexes");
            let scans = NativeCounterSample::gauge("idx_scan", 0, CounterUnit::Count, scope, view, "idx_scan");
            row.counters.counters.push(scans);
            row.catalog.properties.insert("table_has_children".into(), "f".into());
            let mut projected = Archive::default().indexes(CatalogUse::Judged, [Some(&row)]);
            let Some((_, Row::Index(index))) = projected.rows.pop() else { panic!("an index") };
            (index.is_disabled, index.state, index.reads)
        };
        assert_eq!(read("t", None), (false, None, Some(0.0)));
        assert_eq!(read("f", Some("left")), (true, None, Some(0.0)));
        assert_eq!(read("f", Some("running")), (false, Some(Building), None), "nothing can read it yet");
        assert_eq!(read("f", None), (true, Some(MaybeBuilding), None), "a standby can't say");
    }

    /// A finding names the keys, and whoever reads it could confirm a guess of the expression with its digest.
    #[test]
    fn expressions_among_the_keys_compare_by_a_label_and_never_show_their_digest() {
        let digests = ["9e107d9d372bb6826bd81d3542a419d6", "e4d909c290d0fb1ca068ffaddf22cbd0"];
        let rows = [digests[0], digests[0], digests[1]].map(|digest| {
            let mut row = recorded_index();
            row.catalog.digests.insert("expressions".into(), digest.into());
            row
        });
        let projected = Archive::default().indexes(CatalogUse::Judged, rows.iter().map(Some));
        let keys = projected.rows.iter().map(|(_, row)| {
            let Row::Index(index) = row else { panic!("an index") };
            index.columns[0].as_str()
        });
        let keys: Vec<_> = keys.collect();
        assert_eq!(keys, ["([expression]#1:0) DESC", "([expression]#1:0) DESC", "([expression]#2:0) DESC"]);
    }

    #[test]
    fn the_reads_of_a_table_that_is_kept_in_children_are_unknown_and_the_others_say_since_when_they_count() {
        let read = |schema: &str, has_children: Option<&str>| {
            let mut index = recorded_index();
            index.catalog.properties.insert("schema_name".into(), schema.into());
            index.catalog.properties.extend(has_children.map(|has| ("table_has_children".into(), has.into())));
            let (scope, view) = (MeasurementScope::Database, "pg_stat_user_indexes");
            let mut scans = NativeCounterSample::gauge("idx_scan", 0, CounterUnit::Count, scope, view, "idx_scan");
            scans.reset = ResetMarker::At("2026-05-01T00:00:00Z".into());
            index.counters.counters.push(scans);
            let mut projected = Archive::default().indexes(CatalogUse::Judged, [Some(&index)]);
            let Some((_, Row::Index(index))) = projected.rows.pop() else { panic!("an index") };
            (index.reads, index.scans, index.counters_since)
        };
        let known = (Some(0.0), Some(0.0), Some("2026-05-01T00:00:00Z".into()));
        assert_eq!(read("sales", Some("f")), known);
        for (schema, has_children) in [("sales", Some("t")), ("sales", None), ("_timescaledb_internal", Some("f"))] {
            assert_eq!(read(schema, has_children), (None, None, None), "{schema} {has_children:?}");
        }
    }

    /// The collector reads the columns more seldom than the indexes, so a short window can have only the indexes.
    #[test]
    fn an_index_whose_columns_nobody_read_is_there_for_a_person_and_for_no_check() {
        let mut index = recorded_index();
        index.catalog.properties.insert("native_keys".into(), "1".into());
        let read = |used| Archive::default().indexes(used, [Some(&index)]);
        let shown = read(CatalogUse::Shown);
        let [(positions, Row::IndexWithoutNames(index))] = shown.rows.as_slice() else { panic!("the index") };
        assert!(shown.complete);
        assert_eq!((positions.as_slice(), index.name.as_str()), (&[0][..], "by_total"));
        assert_eq!(index.columns, ["? DESC"]);
        let judged = read(CatalogUse::Judged);
        assert!(judged.rows.is_empty() && !judged.complete);
    }

    #[test]
    fn a_known_but_unavailable_predicate_never_becomes_an_unfiltered_index() {
        let mut sample = recorded_index();
        let archive = Archive::default();
        let projected = archive.indexes(CatalogUse::Judged, [Some(&sample)]);
        assert!(projected.complete && projected.rows.len() == 1);
        sample.catalog.digests.insert("predicate".into(), "e4d909c290d0fb1ca068ffaddf22cbd0".into());
        let invalid = archive.indexes(CatalogUse::Judged, [Some(&sample)]);
        assert!(!invalid.complete && invalid.rows.is_empty());
    }
}
