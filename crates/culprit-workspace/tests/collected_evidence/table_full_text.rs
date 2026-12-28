use super::fixture::Fixture;
use crate::capture_fixtures::mssql_test_ext::{MssqlFact, TableMssqlTestExt};
use crate::capture_fixtures::own_reports;
use crate::capture_fixtures::table_full_text::TableFullTextCase;
use crate::capture_fixtures::table_full_text::assert_table_metadata_capture;
use crate::capture_fixtures::table_full_text::table_full_text_evidence;
use culprit_core::telemetry::*;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::coverage::SourceState;
use culprit_mssql::catalog::{
    interpretation::scan::{CatalogScan, Table},
    projection::MssqlTableExt,
};
use culprit_protocol::TelemetryStream;
const FAMILY: &[EvidenceFamily] = &[EvidenceFamily::OperationalSamples];

#[tokio::test]
async fn original_cdc_enrollment_replays_without_inventing_job_progress_or_live_reads() {
    use crate::capture_fixtures::table_cdc::TableCdcCase;
    use crate::capture_fixtures::table_cdc::table_cdc_evidence;
    for case in TableCdcCase::ALL {
        let (source, records) = table_cdc_evidence(case);
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let recovery_reads = fixture.recovery_object_reads();
        let capture = fixture.read_families(FAMILY).await;
        assert_table_metadata_capture(&capture, &source, &records);
        assert_eq!(fixture.recovery_object_reads(), recovery_reads);
    }
}

#[tokio::test]
async fn original_table_catalog_states_share_the_scan_interpretation_without_current_database_or_recovery() {
    for case in TableFullTextCase::ALL {
        let (source, records) = table_full_text_evidence(case);
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let opened = fixture.recovery_object_reads();
        let capture = fixture.read_families(FAMILY).await;
        assert_table_metadata_capture(&capture, &source, &records);
        let analysis = own_reports::table_full_text::replayed(&capture);
        let report = own_reports::table_full_text::only(&analysis.report);
        assert_eq!(analysis.context.source, source);
        assert_eq!(
            serde_json::to_value(&analysis).unwrap(),
            serde_json::json!({"context": &analysis.context, "report": &analysis.report})
        );
        assert_eq!(report.native_rows, Some(records.len() as u32));
        assert_eq!(report.observed_rows, records.len() as u32);
        assert_eq!(
            report.observed_from.as_deref(),
            Some(source.observation.snapshot().unwrap().observed_from.as_str())
        );
        assert_eq!(fixture.recovery_object_reads(), opened);
        for entry in &report.entries {
            let original = records
                .iter()
                .find_map(|record| match record {
                    TelemetryRecord::Operational(row) if Some(&row.key) == entry.observation_key.as_ref() => Some(row),
                    _ => None,
                })
                .unwrap();
            let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(MssqlFact::MssqlTable(
                table,
            ))) = &original.body
            else {
                panic!()
            };
            assert_eq!(table.schema, entry.schema);
            assert_eq!(table.name, entry.table);
            let mut scan: culprit_core::SnapshotDraft = serde_json::from_str(include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../fixtures/mssql-demo.json"
            )))
            .unwrap();
            let scan_table = &mut scan.tables[0];
            scan_table.schema = table.schema.clone();
            scan_table.name = table.name.clone();
            scan_table.native = Some(culprit_core::NativeTableFacts::Mssql(Default::default()));
            scan_table.mssql_mut().unwrap().full_text = Some(table.full_text.clone());
            let first = &scan.tables[0];
            let mut expected = CatalogScan { engine: &scan.server.engine, sources: &scan.sources }
                .full_text(first.own::<MssqlTableExt>().into_iter().map(|native| Table::from((&first.base, native))))
                .unwrap()
                .unwrap()
                .entries
                .remove(0);
            expected.observation_key = entry.observation_key.clone();
            assert_eq!(serde_json::to_value(entry).unwrap(), serde_json::to_value(expected).unwrap());
            if table.full_text.index.is_none() {
                assert!(entry.metrics.is_empty());
            }
        }
        if case == TableFullTextCase::SourceDenied {
            assert_eq!(report.source_state, Some(SourceState::Unavailable));
            assert!(report.entries.is_empty());
        }
        if case == TableFullTextCase::Partial {
            assert_eq!(report.source_state, Some(SourceState::Partial));
        }
        let wrong = fixture.read_families(&[EvidenceFamily::ActivityObservations]).await;
        assert!(own_reports::table_full_text::explain(&wrong).is_err());
    }
}

#[tokio::test]
async fn a_missing_table_body_is_unknown_and_cannot_become_a_no_index_row_or_a_complete_empty_catalog() {
    let (source, records) = table_full_text_evidence(TableFullTextCase::Enabled);
    let fixture = Fixture::new(source.clone(), records).await;
    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    let capture = fixture.read_families(FAMILY).await;
    let analysis = own_reports::table_full_text::replayed(&capture);
    let report = own_reports::table_full_text::only(&analysis.report);
    assert_eq!(report.native_rows, Some(1));
    assert_eq!(report.observed_rows, 0);
    assert_eq!(report.read_complete, Some(false));
    assert_eq!(report.source_state, Some(SourceState::Partial));
    assert!(report.entries.is_empty());
    assert!(report.limitations.contains(&culprit_model::t!("view.table_full_text.limit.read")));
    assert_eq!(analysis.context.source, source);
    assert_eq!(capture.metrics().recovery_objects, 0);
}

#[tokio::test]
async fn original_table_storage_configuration_replays_exactly_without_current_metadata_or_size_inference() {
    use crate::capture_fixtures::table_storage::TableStorageCase;
    use crate::capture_fixtures::table_storage::table_storage_evidence;
    for case in TableStorageCase::ALL {
        let (source, records) = table_storage_evidence(case);
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let opened = fixture.recovery_object_reads();
        let capture = fixture.read_families(FAMILY).await;
        assert_table_metadata_capture(&capture, &source, &records);
        assert_eq!(fixture.recovery_object_reads(), opened);
        for row in capture.records() {
            let TelemetryRecord::Operational(row) = &row.row().record else { panic!() };
            let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(MssqlFact::MssqlTable(
                table,
            ))) = &row.body
            else {
                panic!()
            };
            assert!(table.is_valid());
            assert!(table.estimated_rows.is_none());
            assert!(table.reserved_bytes.is_none());
            assert_eq!(table.identity.database_id, 7);
        }
        let source_state = capture.source().observation.snapshot().unwrap().sources[0].state;
        if case == TableStorageCase::SourceDenied {
            assert_eq!(source_state, SourceState::Unavailable);
            assert!(capture.records().is_empty());
        }
        if case == TableStorageCase::Partial {
            assert_eq!(source_state, SourceState::Partial);
        }
    }
}

#[tokio::test]
async fn original_temporal_configuration_keeps_exact_native_fields_and_source_coverage_without_live_reads() {
    use crate::capture_fixtures::table_temporal::TableTemporalCase;
    use crate::capture_fixtures::table_temporal::table_temporal_evidence;
    for case in TableTemporalCase::ALL {
        let (source, records) = table_temporal_evidence(case);
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let opened = fixture.recovery_object_reads();
        let capture = fixture.read_families(FAMILY).await;
        assert_table_metadata_capture(&capture, &source, &records);
        let analysis = own_reports::table_temporal::replayed(&capture);
        let report = own_reports::table_temporal::only(&analysis.report);
        assert_eq!(analysis.context.source, source);
        assert_eq!(report.native_rows, Some(records.len() as u32));
        assert_eq!(report.observed_rows, records.len() as u32);
        assert_eq!(fixture.recovery_object_reads(), opened);
        for (entry, record) in report.entries.iter().zip(&records) {
            let TelemetryRecord::Operational(row) = record else { panic!() };
            let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(MssqlFact::MssqlTable(
                table,
            ))) = &row.body
            else {
                panic!()
            };
            assert_eq!(entry.observation_key.as_deref(), Some(row.key.as_str()));
            assert_eq!(entry.fields[0].availability, table.temporal_configuration.temporal_type_availability);
            assert_eq!(entry.fields.len(), 6);
        }
        if case == TableTemporalCase::SourceDenied {
            assert_eq!(report.source_state, Some(SourceState::Unavailable));
            assert!(report.entries.is_empty());
        }
        if case == TableTemporalCase::Partial {
            assert_eq!(report.source_state, Some(SourceState::Partial));
        }
        let wrong = fixture.read_families(&[EvidenceFamily::ActivityObservations]).await;
        assert!(own_reports::table_temporal::explain(&wrong).is_err());
    }
}
#[tokio::test]
async fn missing_original_table_body_is_not_an_empty_or_ordinary_temporal_configuration() {
    use crate::capture_fixtures::table_temporal::TableTemporalCase;
    use crate::capture_fixtures::table_temporal::table_temporal_evidence;
    let (source, records) = table_temporal_evidence(TableTemporalCase::SystemVersioned);
    let fixture = Fixture::new(source, records).await;
    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    let capture = fixture.read_families(FAMILY).await;
    let analysis = own_reports::table_temporal::replayed(&capture);
    let report = own_reports::table_temporal::only(&analysis.report);
    assert_eq!(report.native_rows, Some(1));
    assert_eq!(report.observed_rows, 0);
    assert_eq!(report.read_complete, Some(false));
    assert!(report.entries.is_empty());
    assert!(report.limitations.contains(&culprit_model::t!("view.table_temporal.limit.read")));
    assert_eq!(capture.metrics().recovery_objects, 0);
}
