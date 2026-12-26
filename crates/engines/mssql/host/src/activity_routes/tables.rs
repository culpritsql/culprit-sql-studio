//! Verify SQL Server table decoding and `TelemetryRecord` wire round-trip through the installed `MssqlBinding`.

use crate::MssqlBinding;
use culprit_core::{
    ObservationBody,
    facts::{EngineFact, MssqlFact},
    telemetry::*,
};
use culprit_model::Counter;
use culprit_mssql::{
    catalog::{MssqlCatalogAvailability, tables::MssqlTableSnapshot},
    row::{NativeRow, Val},
};
use culprit_mssql_provider::{
    CatalogRead,
    native_test_support::scripted::{StreamScript, catalog as native, replace},
    sources,
};
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};
use culprit_provider_contract::{TelemetryProvider, TelemetryRequest};
use culprit_read::ReadBatch;

fn identity() -> NativeRow {
    NativeRow::of(&[
        ("database_name", Val::Text("sample".into())),
        ("incarnation", Val::Text("logical-guid".into())),
        ("physical_incarnation", Val::Text("physical-guid".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
    ])
}

async fn bind_table_row(row: NativeRow) -> (TelemetryRecord, MssqlTableSnapshot) {
    let metadata_at = |at| replace(&native::clock(at), &[("metadata_visibility", Val::Int(1))]);
    let script = StreamScript {
        replies: vec![
            Ok(vec![NativeRow::of(&[("edition", Val::Int(5))])]),
            Ok(vec![identity()]),
            Ok(vec![metadata_at("2020-01-01T06:02:00Z")]),
            Ok(vec![native::pressure()]),
            Ok(vec![native::pressure()]),
            Ok(vec![identity()]),
            Ok(vec![metadata_at("2020-01-01T06:02:01Z")]),
        ],
        batches: vec![Ok(ReadBatch { rows: vec![row], complete: true })],
        ..Default::default()
    };
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Tables),
        budget: CollectionBudget::default(),
    };
    let (provider, trace) = script.provider("fixture.invalid", 1433).unwrap();
    let mut source = MssqlBinding(provider).telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    let initial = source.describe().await.unwrap();
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("tables operational page")
    };
    assert!(next_cursor.is_none());
    assert_eq!(records.len(), 1);
    let record = records.into_iter().next().unwrap();
    let round_tripped: TelemetryRecord = serde_json::from_slice(&serde_json::to_vec(&record).unwrap()).unwrap();
    assert_eq!(round_tripped, record);
    let TelemetryRecord::Operational(observation) = &round_tripped else { panic!("operational observation") };
    let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlTable(table))) = &observation.body else {
        panic!("table fact")
    };
    assert_eq!(observation.source, sources::TABLES.name);
    assert_eq!(observation.key, table.identity.key().unwrap());
    let table = (**table).clone();
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    assert_eq!(completed.observation.snapshot().unwrap().records, 1);
    assert_eq!(completed.observation.snapshot().unwrap().sources[0].source, sources::TABLES.name);
    assert_eq!(trace.stream_count(), 1);
    assert_eq!(source.query_count(), 8);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
    (round_tripped, table)
}

#[tokio::test]
async fn table_operational_telemetry_record_roundtrips_with_available_denied_and_temporal_rows_through_binding() {
    let (_, available) = bind_table_row(native::row(CatalogRead::Tables)).await;
    assert_eq!(available.full_text.availability, MssqlCatalogAvailability::Available);
    let index = available.full_text.index.as_ref().expect("decoded full-text index");
    assert_eq!(index.enabled, Some(false));
    assert_eq!(index.last_crawl_completed, Some(true));
    assert_eq!(available.estimated_rows, Some(Counter::new(9_007_199_254_740_993)));

    let (_, denied) = bind_table_row(native::without_full_text(2)).await;
    assert_eq!(denied.full_text.availability, MssqlCatalogAvailability::PermissionDenied);
    assert!(denied.full_text.index.is_none());
    assert_eq!(denied.estimated_rows, Some(Counter::new(9_007_199_254_740_993)));

    let temporal_row = replace(
        &native::without_full_text(0),
        &[
            ("temporal_type", Val::Int(2)),
            ("temporal_type_desc", Val::Text("SYSTEM_VERSIONED_TEMPORAL_TABLE".into())),
            ("history_table_id", Val::Int(200)),
            ("history_retention_period", Val::Int(6)),
            ("history_retention_period_unit", Val::Int(5)),
            ("history_retention_period_unit_desc", Val::Text("MONTH".into())),
        ],
    );
    let (_, temporal) = bind_table_row(temporal_row).await;
    assert_eq!(temporal.full_text.availability, MssqlCatalogAvailability::Available);
    assert!(temporal.full_text.index.is_none());
    assert_eq!(temporal.temporal_configuration.temporal_type, Some(2));
    assert_eq!(temporal.temporal_configuration.temporal_type_desc.as_deref(), Some("SYSTEM_VERSIONED_TEMPORAL_TABLE"));
    assert_eq!(temporal.temporal_configuration.history_table_id, Some(200));
    assert_eq!(temporal.temporal_configuration.history_retention_period, Some(6));
    assert_eq!(temporal.temporal_configuration.history_retention_period_unit, Some(5));
    assert_eq!(temporal.temporal_configuration.history_retention_period_unit_desc.as_deref(), Some("MONTH"));
}
