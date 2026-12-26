//! The saved table `public.orders` of a YugabyteDB database, and a foreign key that nobody validated.
use super::mysql::Saved;
use super::*;
use culprit_model::runtime_measurement::MeasurementValue;

pub(super) fn snapshot(dataset: SnapshotDataset, source: &str, records: u32) -> CollectionDescription {
    CollectionDescription {
        target: DatabaseIdentity::server(engine_ids::YUGABYTE, "shop", "yb.example.invalid", 5433, None).into(),
        partition: SourcePartition::Target,
        source: source.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset,
            observed_from: "2020-01-01T10:00:00Z".into(),
            observed_until: "2020-01-01T10:00:01Z".into(),
            records,
            sources: vec![StateSourceCoverage::collected(source.into(), records)],
        }),
    }
}

fn definition(id: &str, database: &str, object_type: &str, properties: &[(&str, &str)]) -> NativeCatalogDefinition {
    NativeCatalogDefinition {
        identity: NativeIdentity::new(id).qualified("database_oid", database).qualified("node", "yb-1:5433"),
        object_type: object_type.into(),
        properties: properties.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect(),
        definition: None,
        predicate: None,
        digests: Default::default(),
    }
}

/// The table, in the database with this object ID.
pub(super) fn table(database: &str) -> Saved {
    let properties = [("schema_name", "public"), ("name", "orders"), ("kind", "r"), ("has_pk", "true")];
    let catalog = definition("60000", database, "docdb-table", &properties);
    let (count, scope) = (CounterUnit::Count, MeasurementScope::Node);
    let counters = NativeCounterSet {
        ratios: vec![],
        ratio_gaps: vec![],
        identity: catalog.identity.clone(),
        scope,
        counters: vec![NativeCounterSample {
            value: MeasurementValue::Real(250_000.0),
            ..NativeCounterSample::gauge("estimated-rows", 0, count, scope, "pg_class", "reltuples")
        }],
        properties: [("object_type".into(), "docdb-table".into())].into(),
    };
    let key = catalog.key().unwrap();
    let body = culprit_core::ObservationBody::CatalogCounters(Box::new(NativeCatalogCounters { catalog, counters }));
    let row = TelemetryRecord::Operational(culprit_core::Observation::sample("pg_class", key, body));
    (snapshot(SnapshotDataset::Tables, "pg_class", 1), vec![row])
}

/// The constraint of that table.
pub(super) fn check_constraint(database: &str) -> Saved {
    let properties = [
        ("name", "orders_account_fk"),
        ("schema_name", "public"),
        ("table_name", "orders"),
        ("relation_oid", "60000"),
        ("constraint_type", "f"),
        ("validated", "false"),
        ("inheritance_child", "true"),
    ];
    let constraint = definition("60010", database, "constraint", &properties);
    let fact = ObjectDefinitionFact::NativeCatalog(Box::new(constraint));
    let row = TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new("pg_constraint".into(), fact).unwrap());
    (snapshot(SnapshotDataset::CheckConstraints, "pg_constraint", 1), vec![row])
}
