//! Verify operational `TelemetryRecord` wire round-trip for SQL Server table snapshots with and without full-text.
use culprit_core::{
    Observation, ObservationBody,
    facts::{EngineFact, MssqlFact},
    telemetry::TelemetryRecord,
};
use culprit_mssql::catalog::{
    MssqlCatalogAvailability,
    tables::{
        MssqlFullTextChangeTracking, MssqlFullTextIndex, MssqlTableFullText, MssqlTableSizeSource, MssqlTableSnapshot,
        MssqlTableStorageConfiguration, MssqlTableTemporalConfiguration,
    },
};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_mssql_provider::sources;

#[test]
fn table_operational_telemetry_record_roundtrips_with_available_and_denied_full_text() {
    for full_text in [
        MssqlTableFullText {
            availability: MssqlCatalogAvailability::Available,
            index: Some(MssqlFullTextIndex {
                unique_index_id: Some(1),
                catalog_id: Some(5),
                enabled: Some(true),
                change_tracking: Some(MssqlFullTextChangeTracking::Automatic),
                last_crawl_completed: None,
            }),
        },
        MssqlTableFullText { availability: MssqlCatalogAvailability::PermissionDenied, index: None },
    ] {
        let table = MssqlTableSnapshot {
            identity: MssqlObjectIdentity {
                database_id: 7,
                object_id: 1001,
                created_without_offset: "2020-01-01T00:00:00.000".into(),
            },
            schema: "dbo".into(),
            name: "orders".into(),
            modified_without_offset: "2020-01-01T01:00:00.000".into(),
            estimated_rows: Some("42".into()),
            reserved_bytes: Some("16384".into()),
            data_bytes: Some("8192".into()),
            index_bytes: Some("8192".into()),
            in_row_bytes: Some("8192".into()),
            lob_bytes: Some("0".into()),
            row_overflow_bytes: Some("0".into()),
            has_primary_key: Some(true),
            is_heap: Some(false),
            size_source: MssqlTableSizeSource::PartitionStatistics,
            full_text,
            heap_configuration: None,
            storage_configuration: MssqlTableStorageConfiguration {
                memory_optimized: Some(false),
                durability: Some(0),
                durability_desc: Some("SCHEMA_AND_DATA".into()),
            },
            temporal_configuration: MssqlTableTemporalConfiguration {
                temporal_type_availability: MssqlCatalogAvailability::Available,
                temporal_type: Some(0),
                temporal_type_desc_availability: MssqlCatalogAvailability::Available,
                temporal_type_desc: Some("NON_TEMPORAL_TABLE".into()),
                history_table_id_availability: MssqlCatalogAvailability::Available,
                history_table_id: None,
                history_retention_period_availability: MssqlCatalogAvailability::Available,
                history_retention_period: None,
                history_retention_period_unit_availability: MssqlCatalogAvailability::Available,
                history_retention_period_unit: None,
                history_retention_period_unit_desc_availability: MssqlCatalogAvailability::Available,
                history_retention_period_unit_desc: None,
            },
            tracked_by_cdc: Some(false),
        };
        assert!(table.is_valid());
        let record = TelemetryRecord::Operational(Observation::sample(
            sources::TABLES.name,
            table.identity.key().unwrap(),
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlTable(Box::new(table)))),
        ));
        assert_eq!(serde_json::from_slice::<TelemetryRecord>(&serde_json::to_vec(&record).unwrap()).unwrap(), record);
    }
}
