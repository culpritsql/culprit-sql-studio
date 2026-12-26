//! The saved table `public.users` of a PostgreSQL database, with its columns and indexes.
use super::*;
use culprit_postgres_knowledge::family::catalog::{CatalogRow, DefinitionIdentity};
use culprit_protocol::CatalogDefinitionKind;

pub(super) const COLUMNS: CatalogDefinitionKind = CatalogDefinitionKind::Columns;

pub(super) fn snapshot(dataset: SnapshotDataset, src_name: &str, records: u32) -> CollectionDescription {
    let mut database = DatabaseIdentity::server(engine_ids::POSTGRES, "shop", "pg.internal", 5432, None);
    database.incarnation = Some("16384".into());
    CollectionDescription {
        target: CollectionTarget::Database(database),
        partition: SourcePartition::Target,
        source: src_name.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset,
            observed_from: "2020-01-01T10:00:00Z".into(),
            observed_until: "2020-01-01T10:00:01Z".into(),
            records,
            sources: vec![StateSourceCoverage::collected(src_name.into(), records)],
        }),
    }
}

/// A table and the object IDs that the server gave it and its database.
#[derive(Clone, Copy)]
pub(super) struct Relation {
    pub database: &'static str,
    pub oid: &'static str,
    pub name: &'static str,
}

const USERS: Relation = Relation { database: "16384", oid: "50000", name: "users" };

pub(super) fn table() -> TelemetryRecord {
    table_of(USERS)
}

pub(super) fn table_of(relation: Relation) -> TelemetryRecord {
    let table = NativeCounterSet {
        ratios: vec![],
        ratio_gaps: vec![],
        identity: NativeIdentity::new(relation.oid).qualified("database_oid", relation.database),
        scope: MeasurementScope::Database,
        counters: vec![NativeCounterSample::gauge(
            "rows",
            250_000,
            CounterUnit::Count,
            MeasurementScope::Database,
            "pg_class",
            "rows",
        )],
        properties: std::collections::BTreeMap::from([
            ("schema_name".into(), "public".into()),
            ("table_name".into(), relation.name.into()),
            ("relation_kind".into(), "r".into()),
            ("has_pk".into(), "true".into()),
            ("size_basis".into(), "catalog-estimate".into()),
        ]),
    };
    TelemetryRecord::Operational(culprit_core::Observation::sample(
        "pg_stat_user_tables",
        table.key().unwrap(),
        culprit_core::ObservationBody::CounterSet(Box::new(table)),
    ))
}

pub(super) fn column(name: &str, ord: &str) -> TelemetryRecord {
    column_of(USERS, name, ord)
}

pub(super) fn column_of(relation: Relation, name: &str, ord: &str) -> TelemetryRecord {
    let raw = CatalogRow {
        native_id: format!("{}:{ord}", relation.oid),
        properties: std::collections::BTreeMap::from([
            ("relation_oid".into(), relation.oid.into()),
            ("schema_name".into(), "public".into()),
            ("table_name".into(), relation.name.into()),
            ("column_name".into(), name.into()),
            ("data_type".into(), "text".into()),
            ("nullable".into(), "false".into()),
            ("ordinal".into(), ord.into()),
        ]),
        definition: None,
        has_definition: false,
        digests: Default::default(),
    };
    let def = raw.bind(COLUMNS, relation.database).unwrap();
    TelemetryRecord::ObjectDefinition(
        ObjectDefinitionRecord::new(COLUMNS.source().into(), ObjectDefinitionFact::NativeCatalog(Box::new(def)))
            .unwrap(),
    )
}

pub(super) fn index(
    oid: &str,
    name: &str,
    keys: &str,
    opc_oids: &str,
    key_opc: Option<&str>,
    expr_md5: Option<&str>,
) -> TelemetryRecord {
    index_of(USERS, oid, name, keys, opc_oids, key_opc, expr_md5)
}

pub(super) fn index_of(
    relation: Relation,
    oid: &str,
    name: &str,
    keys: &str,
    opc_oids: &str,
    key_opc: Option<&str>,
    expr_md5: Option<&str>,
) -> TelemetryRecord {
    let id = NativeIdentity::new(oid).qualified("table_oid", relation.oid).qualified("database_oid", relation.database);
    let mut props = std::collections::BTreeMap::from([
        ("schema_name".into(), "public".into()),
        ("table_name".into(), relation.name.into()),
        ("index_name".into(), name.into()),
        ("kind".into(), "btree".into()),
        ("indisunique".into(), "false".into()),
        ("indisprimary".into(), "false".into()),
        ("indisexclusion".into(), "false".into()),
        ("indisready".into(), "true".into()),
        ("native_valid".into(), "true".into()),
        ("native_live".into(), "true".into()),
        ("table_has_children".into(), "false".into()),
        ("native_keys".into(), keys.into()),
        ("native_key_count".into(), "1".into()),
        ("native_opclasses".into(), opc_oids.into()),
        ("native_collations".into(), "100".into()),
        ("native_options".into(), "0".into()),
    ]);
    if let Some(v) = key_opc {
        props.insert("key_opclasses".into(), v.into());
    }
    let digests = expr_md5.map(|digest| ("expressions".to_owned(), digest.into())).into_iter().collect();
    let rec = NativeCatalogCounters {
        catalog: NativeCatalogDefinition {
            identity: id.clone(),
            object_type: "pg_index".into(),
            properties: props,
            definition: None,
            predicate: None,
            digests,
        },
        counters: NativeCounterSet {
            ratios: vec![],
            ratio_gaps: vec![],
            identity: id,
            scope: MeasurementScope::Database,
            counters: vec![NativeCounterSample::gauge(
                "estimated_bytes",
                8 * 1024 * 1024,
                CounterUnit::Bytes,
                MeasurementScope::Database,
                "pg_stat_user_indexes",
                "estimated_bytes",
            )],
            properties: std::collections::BTreeMap::from([
                ("index_name".into(), name.into()),
                ("size_basis".into(), "catalog-estimate".into()),
            ]),
        },
    };
    TelemetryRecord::Operational(culprit_core::Observation::sample(
        "pg_stat_user_indexes",
        rec.catalog.key().unwrap(),
        culprit_core::ObservationBody::CatalogCounters(Box::new(rec)),
    ))
}
