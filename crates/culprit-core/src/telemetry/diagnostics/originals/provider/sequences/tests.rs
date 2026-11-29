use super::*;
use std::collections::BTreeMap;

fn classify(
    engine: Engine,
    schema: &str,
    name: &str,
    value: &str,
    step: &str,
    cycle: Option<&str>,
) -> Option<DiagnosticOriginalCondition> {
    let (source, physical, object, identity) = match engine {
        Engine::Postgres => (
            "postgres-sequences",
            "pg_sequences",
            "sequence",
            NativeIdentity::new("16442").qualified("database_oid", "16384"),
        ),
        Engine::Mysql => (
            "mysql-information_schema.tables",
            "information_schema.tables",
            "auto-increment",
            NativeIdentity::new(serde_json::to_string(&[name]).unwrap()).qualified("schema", schema),
        ),
        _ => unreachable!(),
    };
    let source = CollectionDescription {
        target: crate::DatabaseIdentity::server(engine, "app", "fixture.invalid", 5432, None).into(),
        partition: SourcePartition::Target,
        source: source.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::Snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Sequences,
            observed_from: "2020-01-01T00:00:00Z".into(),
            observed_until: "2020-01-01T00:00:01Z".into(),
            records: 1,
            sources: vec![StateSourceCoverage::collected(physical.into(), 1)],
        }),
    };
    let mut properties: BTreeMap<String, String> = [
        ("name", name),
        ("step", step),
        ("current_value", value),
        ("max_value", "100"),
        ("min_value", "-100"),
        ("column_type", "bigint unsigned"),
    ]
    .map(|(k, v)| (k.into(), v.into()))
    .into();
    if let Some(cycle) = cycle {
        properties.insert("cycle".into(), cycle.into());
    }
    let counters = if engine == Engine::Mysql {
        vec![NativeCounterSample::gauge(
            "next_value",
            value.parse().unwrap(),
            CounterUnit::Count,
            MeasurementScope::Database,
            physical,
            "next_value",
        )]
    } else {
        vec![]
    };
    let catalog = NativeCatalogDefinition {
        identity: identity.clone(),
        object_type: object.into(),
        properties,
        definition: None,
        predicate: None,
    };
    let point = NativeCatalogCounters {
        catalog,
        counters: NativeCounterSet {
            identity,
            scope: MeasurementScope::Database,
            counters,
            properties: BTreeMap::from([("native_source".into(), physical.into())]),
            ratios: vec![],
            ratio_gaps: vec![],
        },
    };
    assert!(point.is_valid());
    let row = TelemetryRecord::Operational(OperationalObservation {
        source: physical.into(),
        key: point.catalog.key().unwrap(),
        fact: OperationalFact::CatalogCounters(Box::new(point)),
    });
    DiagnosticOriginalCondition::from_record(&source, &row)
}

#[test]
fn sequence_allocation_boundaries_preserve_direction_cycle_scope_and_exact_integer_precision() {
    for (value, step, cycle, expected) in [
        ("99", "1", Some("false"), false),
        ("100", "1", Some("false"), true),
        ("-99", "-1", Some("false"), false),
        ("-100", "-1", Some("f"), true),
        ("100", "1", Some("true"), false),
        ("100", "1", None, false),
    ] {
        assert_eq!(classify(Engine::Postgres, "app", "public.invoice_id", value, step, cycle).is_some(), expected);
    }
    for (schema, value, expected) in [("app", u64::MAX, true), ("app", u64::MAX - 1, false), ("other", u64::MAX, false)]
    {
        assert_eq!(
            classify(Engine::Mysql, schema, "app.invoice.id", &value.to_string(), "1", None).is_some(),
            expected
        );
    }
}
