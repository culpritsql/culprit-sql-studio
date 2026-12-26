//! The saved table `audit_events` of a MySQL database, with an index that a wider one covers.
use super::*;

pub(super) type Saved = (CollectionDescription, Vec<TelemetryRecord>);

fn saved(dataset: SnapshotDataset, name: &str, rows: Vec<TelemetryRecord>) -> Saved {
    let source = CollectionDescription {
        target: DatabaseIdentity::server(engine_ids::MYSQL, "shop", "mysql.internal", 3306, None).into(),
        partition: SourcePartition::Target,
        source: name.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset,
            observed_from: "2020-01-01T10:00:00Z".into(),
            observed_until: "2020-01-01T10:00:01Z".into(),
            records: rows.len() as u32,
            sources: vec![StateSourceCoverage::collected(name.into(), rows.len() as u32)],
        }),
    };
    (source, rows)
}

fn definition(id: &str, object_type: &str, properties: &[(&str, &str)]) -> NativeCatalogDefinition {
    NativeCatalogDefinition {
        identity: NativeIdentity::new(id).qualified("schema", "shop"),
        object_type: object_type.into(),
        properties: properties.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect(),
        definition: None,
        predicate: None,
        digests: Default::default(),
    }
}

fn counted(source: &str, catalog: NativeCatalogDefinition, counters: Vec<NativeCounterSample>) -> TelemetryRecord {
    let counters = NativeCounterSet {
        ratios: vec![],
        ratio_gaps: vec![],
        identity: catalog.identity.clone(),
        scope: MeasurementScope::Database,
        counters,
        properties: [("object_type".into(), catalog.object_type.clone())].into(),
    };
    let key = catalog.key().unwrap();
    let body = culprit_core::ObservationBody::CatalogCounters(Box::new(NativeCatalogCounters { catalog, counters }));
    TelemetryRecord::Operational(culprit_core::Observation::sample(source, key, body))
}

/// Its captures of tables, columns, foreign keys and indexes, in this order.
pub(super) fn audit_events() -> [Saved; 4] {
    let (tables, columns) = ("information_schema.tables", "information_schema.columns");
    let (keys, indexes) = ("information_schema.key_column_usage", "information_schema.statistics");
    let (count, scope) = (CounterUnit::Count, MeasurementScope::Database);
    let table = [("name", "audit_events"), ("engine", "InnoDB"), ("table_type", "BASE TABLE"), ("has_pk", "1")];
    let table = counted(
        tables,
        definition("[\"audit_events\"]", "table", &table),
        vec![NativeCounterSample::gauge("row_estimate", 250_000, count, scope, tables, "row_estimate")],
    );
    let column = |name: &str, ordinal: &str| {
        let shape = [("data_type", "bigint"), ("nullable", "NO"), ("extra", ""), ("ordinal", ordinal)];
        let named = [&[("table_name", "audit_events"), ("name", name)][..], &shape].concat();
        let column = definition(&format!("[\"audit_events\",\"{name}\"]"), "column", &named);
        let fact = ObjectDefinitionFact::NativeCatalog(Box::new(column));
        TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(columns.into(), fact).unwrap())
    };
    let part = |index: &str, position: &str, column: &str| {
        let named = [("table_name", "audit_events"), ("index_name", index), ("non_unique", "1"), ("seq", position)];
        let shape = [("column_name", column), ("collation", "A"), ("index_type", "BTREE"), ("visible", "YES")];
        let id = format!("[\"audit_events\",\"{index}\",\"{position}\"]");
        counted(indexes, definition(&id, "index-column", &[named, shape].concat()), vec![])
    };
    let parts = vec![
        part("ix_customer", "1", "customer_id"),
        part("ix_customer_created", "1", "customer_id"),
        part("ix_customer_created", "2", "created_at"),
    ];
    [
        saved(SnapshotDataset::Tables, tables, vec![table]),
        saved(SnapshotDataset::Columns, columns, vec![column("customer_id", "1"), column("created_at", "2")]),
        saved(SnapshotDataset::ForeignKeys, keys, vec![]),
        saved(SnapshotDataset::Indexes, indexes, parts),
    ]
}
