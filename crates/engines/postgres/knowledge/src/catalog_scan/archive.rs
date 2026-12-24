//! PostgreSQL catalog interpretation after selection and original receipt validation.
use super::{project_archived_index, project_sequence, project_table};
use crate::family::retained_catalog::Relations;
use culprit_model::{
    catalog::{NativeCatalogCounters, StatisticsInfo},
    native_counters::{NativeCounterSet, counter_number},
};
use culprit_protocol::{ProjectedCatalog as Projection, ProjectedCatalogRow as Row};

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
    pub fn project_dataset<'a, D>(
        &mut self,
        dataset: &culprit_protocol::DatasetFields<D>,
        sets: impl Iterator<Item = Option<&'a NativeCounterSet>>,
        points: impl Iterator<Item = Option<&'a NativeCatalogCounters>>,
        definitions: impl Iterator<Item = Option<&'a culprit_model::catalog::NativeCatalogDefinition>>,
    ) -> Projection {
        use culprit_protocol::DatasetFields;
        match dataset {
            DatasetFields::Tables => tables(sets),
            DatasetFields::Indexes => self.indexes(points),
            DatasetFields::Sequences => sequences(points),
            DatasetFields::Columns => self.relations.columns(definitions),
            DatasetFields::ForeignKeys => crate::family::retained_catalog::foreign_keys(definitions),
            DatasetFields::CheckConstraints => {
                crate::family::retained_catalog::checks(definitions, super::project_check_constraint)
            }
            _ => Projection { rows: Vec::new(), complete: false },
        }
    }

    pub fn indexes<'a>(&self, rows: impl IntoIterator<Item = Option<&'a NativeCatalogCounters>>) -> Projection {
        self.relations.indexes(rows, |native, filter, names| {
            let def = &native.catalog;
            if def.object_type != "pg_index" {
                return None;
            }
            project_archived_index(&def.properties, def.identity.qualifiers.get("table_oid")?, filter, names, |key| {
                counter_number(&native.counters, key)
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Archive, NativeCatalogCounters, NativeCounterSet, Row, tables};
    use culprit_model::{MeasurementScope, NativeIdentity, catalog::NativeCatalogDefinition};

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
                    ("expressions_md5".into(), "recorded".into()),
                ]
                .into(),
                definition: None,
                predicate: None,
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
            let projected = archive.indexes([Some(&row)]);
            let [(_, Row::Index(index))] = &projected.rows[..] else { panic!("complete index") };
            assert!(projected.complete && index.columns[0].ends_with(" DESC"));
            assert!(row.catalog.properties.remove(field).is_some());
            let rejected = archive.indexes([Some(&row)]);
            assert!(!rejected.complete && rejected.rows.is_empty(), "{field}");
            row.catalog.properties.insert(field.into(), "invalid".into());
            let invalid = archive.indexes([Some(&row)]);
            assert!(!invalid.complete && invalid.rows.is_empty(), "{field}");
        }
    }

    #[test]
    fn a_known_but_unavailable_predicate_never_becomes_an_unfiltered_index() {
        let mut sample = recorded_index();
        let archive = Archive::default();
        let projected = archive.indexes([Some(&sample)]);
        assert!(projected.complete && projected.rows.len() == 1);
        sample.catalog.properties.insert("predicate_md5".into(), "recorded".into());
        let invalid = archive.indexes([Some(&sample)]);
        assert!(!invalid.complete && invalid.rows.is_empty());
    }
}
