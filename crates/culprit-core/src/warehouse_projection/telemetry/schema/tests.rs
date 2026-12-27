use super::{SchemaHeads, WarehouseWindowGap};
use crate::{
    Observation, ObservationBody,
    evidence::EvidenceCapture,
    telemetry::{
        CollectionDescription, ObjectDefinitionFact, ObjectDefinitionRecord, SnapshotDataset, SourceObservation,
        StateSnapshotDescription, TelemetryRecord,
    },
    test_support::captures::ReadOnlyFixture,
};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::{
    DatabaseIdentity, MeasurementScope, NativeIdentity, SourceContinuity, StateSourceCoverage, UtcInstant,
    catalog::{NativeCatalogCounters, NativeCatalogDefinition},
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
};
use culprit_postgres_knowledge::family::catalog::{CatalogRow, DefinitionIdentity};
use culprit_protocol::{CatalogDefinitionKind, SourcePartition};
use std::collections::BTreeMap;

const DATABASE: &str = "16384";
const USERS: &str = "50000";

fn properties(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect()
}

/// One read of `public.users` in a PostgreSQL database.
async fn capture(
    dataset: SnapshotDataset,
    name: &str,
    row: TelemetryRecord,
    family: EvidenceFamily,
) -> EvidenceCapture {
    let mut database = DatabaseIdentity::server(culprit_postgres_knowledge::ID, "shop", "pg.invalid", 5432, None);
    database.incarnation = Some(DATABASE.into());
    let source = CollectionDescription {
        target: database.into(),
        partition: SourcePartition::Target,
        source: name.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset,
            observed_from: "2020-01-01T10:00:00Z".into(),
            observed_until: "2020-01-01T10:00:01Z".into(),
            records: 1,
            sources: vec![StateSourceCoverage::collected(name.into(), 1)],
        }),
    };
    ReadOnlyFixture::capture_selected(source, vec![row], 980_001, "2020-01-01T12:00:00Z", &[family]).await
}

fn column() -> TelemetryRecord {
    let kind = CatalogDefinitionKind::Columns;
    let row = CatalogRow {
        native_id: format!("{USERS}:1"),
        properties: properties(&[
            ("relation_oid", USERS),
            ("schema_name", "public"),
            ("table_name", "users"),
            ("column_name", "email"),
            ("data_type", "text"),
            ("nullable", "false"),
            ("ordinal", "1"),
        ]),
        definition: None,
        has_definition: false,
        digests: Default::default(),
    };
    let fact = ObjectDefinitionFact::NativeCatalog(Box::new(row.bind(kind, DATABASE).unwrap()));
    TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(kind.source().into(), fact).unwrap())
}

/// The server told its filter only as a digest, and PostgreSQL makes an MD5 of it.
fn partial_index() -> TelemetryRecord {
    let identity = NativeIdentity::new("60000").qualified("table_oid", USERS).qualified("database_oid", DATABASE);
    let size = NativeCounterSample::gauge(
        "estimated_bytes",
        8 * 1024 * 1024,
        CounterUnit::Bytes,
        MeasurementScope::Database,
        "pg_stat_user_indexes",
        "estimated_bytes",
    );
    let point = NativeCatalogCounters {
        catalog: NativeCatalogDefinition {
            identity: identity.clone(),
            object_type: "pg_index".into(),
            properties: properties(&[
                ("schema_name", "public"),
                ("table_name", "users"),
                ("index_name", "ix_active"),
                ("kind", "btree"),
                ("indisunique", "false"),
                ("indisprimary", "false"),
                ("indisexclusion", "false"),
                ("indisready", "true"),
                ("native_valid", "true"),
                ("native_live", "true"),
                ("table_has_children", "false"),
                ("native_keys", "1"),
                ("native_key_count", "1"),
                ("native_opclasses", "3126"),
                ("native_collations", "100"),
                ("native_options", "0"),
            ]),
            definition: None,
            predicate: None,
            digests: BTreeMap::from([("predicate".into(), "c76a5e84e4bdee527e274ea30c680d79".into())]),
        },
        counters: NativeCounterSet {
            ratios: vec![],
            ratio_gaps: vec![],
            identity,
            scope: MeasurementScope::Database,
            counters: vec![size],
            properties: properties(&[("index_name", "ix_active"), ("size_basis", "catalog-estimate")]),
        },
    };
    let key = point.catalog.key().unwrap();
    TelemetryRecord::Operational(Observation::sample(
        "pg_stat_user_indexes",
        key,
        ObservationBody::CatalogCounters(Box::new(point)),
    ))
}

/// The index names its column by the number, so the columns have to be read first, whichever was saved first.
#[tokio::test]
async fn a_window_shows_the_catalog_of_every_engine_and_never_hides_that_an_index_has_a_filter() {
    let (indexes, columns) = (EvidenceFamily::OperationalSamples, EvidenceFamily::ObjectDefinitions);
    let kind = CatalogDefinitionKind::Columns;
    let captures = [
        capture(SnapshotDataset::Indexes, "pg_stat_user_indexes", partial_index(), indexes).await,
        capture(SnapshotDataset::Columns, kind.source(), column(), columns).await,
    ];
    let mut heads = SchemaHeads::default();
    for capture in &captures {
        heads.consider(capture, &capture.source().observation.envelope().native_clock());
    }
    let mut gaps = Vec::new();
    let catalog = heads.catalog(&mut gaps).unwrap().expect("a table with an index");
    assert!(gaps.is_empty());
    assert_eq!(catalog.engine, culprit_postgres_knowledge::ID);
    let [index] = catalog.indexes.as_slice() else { panic!("one index") };
    assert_eq!((index.name.as_str(), index.filter.as_deref()), ("ix_active", Some("?")));
    assert_eq!(index.columns, ["email"]);
    assert_eq!(catalog.columns.iter().map(|column| column.name.as_str()).collect::<Vec<_>>(), ["email"]);
    assert_eq!(catalog.observed_at, Some(UtcInstant::parse("2020-01-01T10:00:01Z").unwrap()));
}

/// No schedule of the collector reads the columns of PostgreSQL, so most windows are like this one.
#[tokio::test]
async fn a_window_lists_an_index_whose_columns_nobody_read_and_says_that_their_names_are_missing() {
    let (dataset, family) = (SnapshotDataset::Indexes, EvidenceFamily::OperationalSamples);
    let capture = capture(dataset, "pg_stat_user_indexes", partial_index(), family).await;
    let mut heads = SchemaHeads::default();
    heads.consider(&capture, &capture.source().observation.envelope().native_clock());
    let mut gaps = Vec::new();
    let catalog = heads.catalog(&mut gaps).unwrap().expect("a window with an index");
    let [index] = catalog.indexes.as_slice() else { panic!("one index") };
    assert_eq!((index.name.as_str(), index.columns.concat()), ("ix_active", "?".to_owned()));
    assert!(matches!(gaps.as_slice(), [WarehouseWindowGap::IndexColumnsNotRead { indexes: 1 }]), "{gaps:?}");
}
