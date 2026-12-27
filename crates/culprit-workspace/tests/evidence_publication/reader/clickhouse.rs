use super::*;
use culprit_clickhouse_knowledge::own_conditions::ClickhouseCondition;
use culprit_clickhouse_knowledge::{evidence::ClickHouseIncident, health::original::ClickHouseOriginalCondition};
use culprit_core::telemetry::EngineCondition;

#[tokio::test]
async fn clickhouse_failure_round_trips_through_the_warehouse_with_its_original_identity() {
    let roster = culprit_portable_roster::builtin_roster();
    let catalog = LogicalCatalog::new().unwrap();
    let (source, record) = crate::capture_fixtures::clickhouse::clickhouse_failure();
    assert!(matches!(
        DiagnosticOriginalCondition::from_record(&source, &record),
        Some(DiagnosticOriginalCondition::Engine(EngineCondition::Clickhouse(ClickhouseCondition::Recorded(
            ClickHouseOriginalCondition { incident: ClickHouseIncident::PartsLimit, .. }
        ))))
    ));
    let recovery = crate::capture_fixtures::Recovery::capture(
        "clickhouse:ops",
        catalog.digest(),
        source,
        vec![record.clone()],
        90000,
    );
    let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
    let batch = &range.manifest().batches[0];
    let schema = catalog.get(batch.stream).unwrap();
    let expected = ExportedRecord::new_in(
        &range.manifest().source,
        &range.manifest().capture,
        record,
        roster.require(&range.manifest().source.target.engine()).unwrap(),
    )
    .unwrap();
    let input = Envelope::committed(&range, &batch.batch_id).unwrap().input(1, &expected).unwrap();
    let values = schema
        .fields()
        .iter()
        .zip(schema.project(&input).unwrap())
        .map(|(field, value)| (field.name.into(), value))
        .collect();
    let decode::Decoded::Record(actual) = decode::record(&range, batch.stream, &values, &batch.rows[0]).unwrap() else {
        panic!("expected retained ClickHouse observation")
    };
    assert_eq!(*actual, expected);
}

#[test]
fn relabelling_a_current_clickhouse_original_as_retired_version_one_is_refused() {
    let (mut source, record) = crate::capture_fixtures::clickhouse::clickhouse_failure();
    assert!(matches!(
        DiagnosticOriginalCondition::from_record(&source, &record),
        Some(DiagnosticOriginalCondition::Engine(EngineCondition::Clickhouse(ClickhouseCondition::Recorded(
            ClickHouseOriginalCondition { incident: ClickHouseIncident::PartsLimit, subject: Some(_) }
        ))))
    ));
    source.source = "clickhouse-system-tables-v1".into();
    assert!(DiagnosticOriginalCondition::from_record(&source, &record).is_none());
}
