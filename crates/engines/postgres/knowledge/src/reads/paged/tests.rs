use super::*;
use crate::{
    family::catalog::CatalogRow,
    fixtures::statement_rows::{fields, metadata, row},
};
use culprit_protocol::{CatalogDefinitionKind, StatementCounterBlock};

fn header(recipe: Recipe, meta: &Metadata) -> PageHeader {
    PageRequest {
        owner: crate::reads::fixture_owner(),
        subject: CollectionSubject::Database,
        budget: CollectionBudget::upper_limits(),
        host: "localhost".into(),
        port: 5432,
        recipe,
        approved: None,
    }
    .header(meta, meta.database.clone().into(), None)
    .unwrap()
}

#[test]
fn postgres_statement_page_requires_the_original_database_and_postmaster() {
    let meta = metadata(180_000);
    let page = header(Recipe::Statements, &meta);
    let sample = crate::statements::counters(&row(), &meta).unwrap();
    let known = sample.clone();
    let qualify = |sample| {
        let block = StatementCounterBlock { samples: vec![known.clone(), sample], earlier: None };
        page.qualify(PageRow::StatementCounters(Box::new(block)))
    };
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

struct Capture;
impl culprit_protocol::query_definitions::DefinitionSource for Capture {
    fn scoped_definition(
        &self,
        domain: &'static str,
        identity: &impl serde::Serialize,
    ) -> culprit_model::Result<String> {
        culprit_protocol::capture_digest(&(domain, identity))
    }
}

#[test]
fn postgres_sql_text_cannot_follow_a_substituted_statement_key() {
    let meta = metadata(180_000);
    let page = header(Recipe::Definitions, &meta);
    let statement = fields(&[
        ("dbid", Some("16384")),
        ("userid", Some("10")),
        ("queryid", Some("-42")),
        ("toplevel", Some("false")),
        ("query", Some("select 1")),
        ("source_text_bytes", Some("8")),
    ]);
    let captured = crate::statements::definition(&statement, &meta).unwrap();
    let key = captured.identity().clone();
    let positive = page.statement(captured, &Capture).unwrap();
    assert_eq!(positive.identity, key);
    let original = crate::family::statements::definition(&statement, "query").unwrap();
    let bind = |identity| original.clone().capture("dbid", identity).and_then(|row| page.statement(row, &Capture));
    assert!(positive.is_valid() && positive.matches_source(&Capture).unwrap());
    assert_eq!(positive.source_text_bytes.as_deref(), Some("8"));
    for (field, foreign) in
        [("userid", "11"), ("dbid", "16385"), ("toplevel", "true"), ("postmaster_started_at", "2021-01-01T04:00:00Z")]
    {
        let mut changed = key.clone();
        changed.qualifiers.insert(field.into(), foreign.into());
        assert!(bind(changed).is_err(), "{field}");
    }
    let mut another = key.clone();
    another.query_id = "-43".into();
    assert!(bind(another).is_err());
    assert!(header(Recipe::Statements, &meta).statement(original.capture("dbid", key).unwrap(), &Capture).is_err());
}

/// Only statements share a record. Every other row of the server is a record of its own.
#[test]
fn a_page_takes_as_many_rows_as_its_records_can_carry() {
    let budget = CollectionBudget { max_snapshot_rows: 3, page_rows: 500, ..Default::default() };
    let rows = |page| row_limit(page, &budget);
    assert_eq!([rows(Recipe::Statements), rows(Recipe::Definitions), rows(Recipe::Replication)], [200, 3, 3]);
}
