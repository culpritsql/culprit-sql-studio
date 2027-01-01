//! Verify SQL Server table decoding and `TelemetryRecord` wire round-trip through the installed `MssqlBinding`.

use crate::mssql::{EngineFact, MssqlFact, telemetry::*};
use crate::mssql::{MssqlBinding, scripted::catalog::scheduled};
use crate::{TelemetryProvider, TelemetryRequest};
use culprit_core::ObservationBody;
use culprit_model::Counter;
use culprit_mssql::{
    catalog::{MssqlCatalogAvailability, tables::MssqlTableSnapshot},
    reads::DeclaredRead,
    row::{NativeRow, Val},
};
use culprit_mssql_provider::{
    native_test_support::scripted::{
        catalog::{self as native, Catalog},
        replace,
    },
    sources,
};
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};

async fn bind_table_row(row: NativeRow) -> (TelemetryRecord, MssqlTableSnapshot) {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Tables),
        budget: CollectionBudget::default(),
    };
    let script = scheduled::script(DeclaredRead::Tables, scheduled::EDITIONS[0], vec![row]);
    let (provider, trace) = script.provider("fixture.invalid", 1433).unwrap();
    let mut source = MssqlBinding::bind(provider).telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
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
    assert_eq!(trace.stream_count(), 2, "first which tables there are, then what they have");
    assert_eq!(source.query_count(), 11, "with the question which columns the server has");
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
    (round_tripped, table)
}

#[tokio::test]
async fn table_operational_telemetry_record_roundtrips_with_available_denied_and_temporal_rows_through_binding() {
    let (_, available) = bind_table_row(DeclaredRead::Tables.row()).await;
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
