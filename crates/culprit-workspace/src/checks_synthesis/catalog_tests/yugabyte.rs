//! The saved table `public.orders` of a YugabyteDB database, its columns and indexes, and a foreign key that nobody validated.
use super::mysql::Saved;
use super::*;
use culprit_model::{
    ResetMarker,
    coverage::{OtherMember, OtherMembers},
    native_counters::CounterNature,
    runtime_measurement::MeasurementValue,
};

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

pub(super) fn columns() -> Vec<TelemetryRecord> {
    vec![column("id", "bigint", "1"), column("account_id", "integer", "2")]
}

pub(super) fn column(name: &str, data_type: &str, ordinal: &str) -> TelemetryRecord {
    let properties = [
        ("relation_oid", "60000"),
        ("schema_name", "public"),
        ("table_name", "orders"),
        ("column_name", name),
        ("data_type", data_type),
        ("nullable", "false"),
        ("ordinal", ordinal),
    ];
    let column = definition(&format!("60000:{ordinal}"), "16384", "column", &properties);
    let fact = ObjectDefinitionFact::NativeCatalog(Box::new(column));
    TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new("pg_attribute".into(), fact).unwrap())
}

/// An index of that table. `reads` says which node counted how many.
pub(super) fn index(
    oid: &str,
    name: &str,
    primary: &str,
    keys: &str,
    options: &str,
    reads: Option<(&str, u64)>,
) -> TelemetryRecord {
    let count = keys.split(' ').count().to_string();
    let properties = [
        ("schema_name", "public"),
        ("name", name),
        ("table_name", "orders"),
        ("relation_oid", "60000"),
        ("access_method", "lsm"),
        ("primary", primary),
        ("unique", primary),
        ("ready", "true"),
        ("valid", "true"),
        ("key_numbers", keys),
        ("key_count", &*count),
        ("attribute_count", &*count),
        ("options", options),
        ("key_opclasses", ""),
    ];
    let mut catalog = definition(oid, "16384", "docdb-index", &properties);
    let scope = MeasurementScope::Node;
    let counted = reads.map(|(node, reads)| {
        catalog.identity = catalog.identity.clone().qualified("node", node);
        NativeCounterSample {
            nature: CounterNature::Cumulative,
            reset: ResetMarker::At("2019-06-01T00:00:00Z".into()),
            ..NativeCounterSample::gauge(
                "idx_scan",
                reads,
                CounterUnit::Count,
                scope,
                "pg_stat_user_indexes",
                "idx_scan",
            )
        }
    });
    let counters = NativeCounterSet {
        ratios: vec![],
        ratio_gaps: vec![],
        identity: catalog.identity.clone(),
        scope,
        counters: counted.into_iter().collect(),
        properties: [("object_type".into(), "docdb-index".into())].into(),
    };
    let key = catalog.key().unwrap();
    let body = culprit_core::ObservationBody::CatalogCounters(Box::new(NativeCatalogCounters { catalog, counters }));
    TelemetryRecord::Operational(culprit_core::Observation::sample("pg_index", key, body))
}

/// The indexes as one node of a cluster lists them, which has these nodes.
pub(super) fn indexes_on(node: &str, nodes: &[&str], indexes: Vec<TelemetryRecord>) -> Saved {
    let records = indexes.len() as u32;
    let source = |node: &str| format!("ysql-pg_index-{node}");
    let others = nodes.iter().filter(|other| **other != node);
    let others = others.map(|other| OtherMember { name: format!("{other}.example.invalid"), source: source(other) });
    let others = OtherMembers { listed: others.collect(), all_listed: true };
    let mut header = snapshot(SnapshotDataset::Indexes, "pg_index", records);
    let SourceObservation::Snapshot { snapshot, .. } = &mut header.observation else { panic!("a snapshot") };
    snapshot.sources =
        vec![StateSourceCoverage::collected("pg_index".into(), records).with_other_members(Some(others))];
    header.source = source(node);
    (header, indexes)
}
