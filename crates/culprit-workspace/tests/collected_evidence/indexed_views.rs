use super::fixture::Fixture;
use crate::capture_fixtures::indexed_views::IndexedViewsCase;
use crate::capture_fixtures::indexed_views::indexed_views_evidence;
use crate::capture_fixtures::own_reports;
use crate::capture_fixtures::table_full_text::assert_table_metadata_capture;
use culprit_core::telemetry::*;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::coverage::SourceState;
use culprit_mssql_portable::reports::catalog::MssqlIndexParentKind;
use culprit_protocol::TelemetryStream;
const FAMILY: &[EvidenceFamily] = &[EvidenceFamily::OperationalSamples];
#[tokio::test]
async fn indexed_views_reuse_original_index_catalog_rows_and_keep_table_population_separate() {
    for case in IndexedViewsCase::ALL {
        let (source, records) = indexed_views_evidence(case);
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let opened = fixture.recovery_object_reads();
        let capture = fixture.read_families(FAMILY).await;
        assert_table_metadata_capture(&capture, &source, &records);
        let analysis = own_reports::indexed_views::replayed(&capture);
        let report = own_reports::indexed_views::only(&analysis.report);
        assert_eq!(analysis.context.source, source);
        assert_eq!(report.context.as_ref().unwrap().target, source.target);
        assert_eq!(report.native_index_rows, Some(records.len() as u32));
        assert_eq!(report.observed_index_rows, records.len() as u32);
        assert_eq!(fixture.recovery_object_reads(), opened);
        if matches!(case, IndexedViewsCase::Present | IndexedViewsCase::UsageNotCollected) {
            assert_eq!(report.entries.len(), 2);
            assert_eq!(report.observed_index_rows, 3);
            for entry in &report.entries {
                let original = records
                    .iter()
                    .find_map(|record| match record {
                        TelemetryRecord::Operational(row) if Some(&row.key) == entry.observation_key.as_ref() => {
                            Some(row)
                        }
                        _ => None,
                    })
                    .unwrap();
                let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::MssqlIndex(index),
                )) = &original.body
                else {
                    panic!()
                };
                assert_eq!(index.parent_kind, MssqlIndexParentKind::IndexedView);
                assert_eq!(entry.parent_object, index.parent_object);
                assert_eq!(entry.usage, index.usage);
                assert_eq!(entry.configuration.as_ref().unwrap().parent_kind, MssqlIndexParentKind::IndexedView);
            }
        } else {
            assert!(report.entries.is_empty());
        }
        if case == IndexedViewsCase::Partial {
            assert_eq!(report.source.state, SourceState::Partial);
        }
        if case == IndexedViewsCase::Denied {
            assert_eq!(report.source.state, SourceState::Unavailable);
        }
        let wrong = fixture.read_families(&[EvidenceFamily::ActivityObservations]).await;
        assert!(own_reports::indexed_views::explain(&wrong).is_err());
    }
}
#[tokio::test]
async fn a_missing_original_view_row_keeps_the_native_population_and_partial_receipt_without_recovery() {
    let (source, records) = indexed_views_evidence(IndexedViewsCase::Present);
    let fixture = Fixture::new(source.clone(), records).await;
    fixture.remove_row(TelemetryStream::OperationalSamples, 1);
    let capture = fixture.read_families(FAMILY).await;
    let analysis = own_reports::indexed_views::replayed(&capture);
    let report = own_reports::indexed_views::only(&analysis.report);
    assert_eq!(report.native_index_rows, Some(3));
    assert_eq!(report.observed_index_rows, 2);
    assert_eq!(report.entries.len(), 1);
    assert_eq!(report.read_complete, Some(false));
    assert_eq!(report.source.state, SourceState::Partial);
    assert_eq!(capture.metrics().recovery_objects, 0);
}

#[tokio::test]
async fn indexed_view_canonical_receipts_and_payload_bytes_survive_a_different_reader_locale() {
    let (source, records) = indexed_views_evidence(IndexedViewsCase::Present);
    let fixture = Fixture::new(source.clone(), records.clone()).await;
    let opened = fixture.recovery_object_reads();
    let original = culprit_model::i18n::scope_async("en", fixture.read_families(FAMILY)).await;
    assert_table_metadata_capture(&original, &source, &records);
    let original_rows = original
        .records()
        .iter()
        .map(|record| {
            (serde_json::to_vec(record.row()).unwrap(), record.native_payload_sha256().to_owned(), record.row_ordinal())
        })
        .collect::<Vec<_>>();
    let restored = culprit_model::i18n::scope_async("fr", fixture.read_families(FAMILY)).await;
    assert_table_metadata_capture(&restored, &source, &records);
    for (record, (bytes, digest, ordinal)) in restored.records().iter().zip(original_rows) {
        assert_eq!(serde_json::to_vec(record.row()).unwrap(), bytes);
        assert_eq!(record.native_payload_sha256(), digest);
        assert_eq!(record.row().payload_sha256().unwrap(), digest);
        assert_eq!(record.row_ordinal(), ordinal);
        let encoded = serde_json::to_vec(record.row()).unwrap();
        let decoded: ExportedRecord = culprit_model::i18n::scope("de", || serde_json::from_slice(&encoded).unwrap());
        assert_eq!(&decoded, record.row());
        assert_eq!(decoded.payload_sha256().unwrap(), digest);
    }
    let report = culprit_model::i18n::scope("fr", || own_reports::indexed_views::replayed(&restored)).report;
    assert_eq!(own_reports::indexed_views::only(&report).entries.len(), 2);
    assert_eq!(original.metrics().recovery_objects, 0);
    assert_eq!(restored.metrics().recovery_objects, 0);
    assert_eq!(fixture.recovery_object_reads(), opened);
}
