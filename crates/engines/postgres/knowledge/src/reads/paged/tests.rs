use super::*;
use crate::{
    family::catalog::CatalogRow,
    fixtures::statement_rows::{fields, metadata, row},
};
use culprit_protocol::CatalogDefinitionKind;

fn header(recipe: Recipe, meta: &Metadata) -> PageHeader {
    PageHeader {
        read: recipe,
        target: meta.database.clone().into(),
        partition: SourcePartition::Target,
        execution: None,
        settings: None,
        standby: meta.standby,
        observed_from: meta.at.clone(),
        sources: rows::sources(recipe, meta),
        owner: crate::reads::fixture_owner(),
        max_sql_bytes: 1024,
    }
}

#[test]
fn postgres_statement_page_requires_the_original_database_and_postmaster() {
    let meta = metadata(180_000);
    let page = header(Recipe::Statements, &meta);
    let sample = crate::statements::counters(&row(), &meta).unwrap();
    let qualify = |sample| page.qualify(PageRow::StatementCounters(Box::new(sample)));
    assert!(qualify(sample.clone()).is_ok());
    for (key, value) in [("dbid", "16385"), ("postmaster_started_at", "2020-01-01T04:00:00Z")] {
        let mut other = sample.clone();
        other.identity.qualifiers.insert(key.into(), value.into());
        assert!(other.is_valid());
        assert!(qualify(other).is_err(), "{key}");
    }
    let mut other = sample;
    other.identity.qualifiers.remove("postmaster_started_at");
    assert!(qualify(other).is_err());
}

#[test]
fn postgres_catalog_page_checks_the_original_object_and_database_beyond_the_view_name() {
    let meta = metadata(180_000);
    let kind = CatalogDefinitionKind::ForeignKeys;
    let page = header(Recipe::Catalog(kind), &meta);
    let admit = |recorded, database: &str| {
        let row = CatalogRow {
            native_id: "17233".into(),
            properties: Default::default(),
            definition: None,
            has_definition: false,
        }
        .bind(recorded, database)
        .unwrap();
        page.qualify(PageRow::Catalog(kind, culprit_model::catalog::CatalogEvidence::Definition(Box::new(row))))
    };
    assert!(admit(kind, "16384").is_ok());
    assert!(admit(kind, "16385").is_err());
    assert!(admit(CatalogDefinitionKind::Checks, "16384").is_err());
}

#[test]
fn postgres_operational_page_rejects_relabelled_and_unselected_counter_sets() {
    use crate::operational::{Selection, decode};
    let meta = metadata(180_000);
    let page = header(Recipe::Operational, &meta);
    let (source, counters) = decode(
        &fields(&[
            ("native_source", Some("pg_stat_database")),
            ("native_values", Some(r#"{"datname":"app","deadlocks":0,"stats_reset":"2020-01-01T05:30:00Z"}"#)),
        ]),
        &meta,
        Selection::Database,
    )
    .unwrap();
    assert!(page.qualify(PageRow::Counters(source.clone(), counters.clone())).is_ok());
    assert!(page.qualify(PageRow::Counters("pg_database".into(), counters.clone())).is_err());
    let mut other = counters.clone();
    other.identity.qualifiers.insert("dbid".into(), "16385".into());
    assert!(page.qualify(PageRow::Counters(source, other)).is_err());

    let (instance, archiver) = decode(
        &fields(&[
            ("native_source", Some("pg_stat_archiver")),
            (
                "native_values",
                Some(r#"{"archived_count":42,"failed_count":null,"stats_reset":"2020-01-01T05:30:00Z"}"#),
            ),
        ]),
        &meta,
        Selection::Instance,
    )
    .unwrap();
    assert!(page.qualify(PageRow::Counters(instance, archiver)).is_err());
}
