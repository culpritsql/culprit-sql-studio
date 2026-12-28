use crate::capture_fixtures::MssqlFact;
use culprit_core::{facts::EngineFact, telemetry::*};
use culprit_evidence::analytical::{
    RowProjection,
    evidence::{EvidenceFamily, EvidenceReadBudget},
    indexes::IndexKey,
};
use culprit_model::{coverage::SourceState, error::ErrorCode};
use culprit_mssql::suspect_pages;
use culprit_protocol::TelemetryStream;

use culprit_core::evidence::{CommittedRange, EvidenceCapture};
use culprit_store_clickhouse::catalog::SchemaCatalog;

pub(in crate::adapter_conformance::clickhouse) use crate::capture_fixtures::suspect_pages::SuspectPageHistoryCase as Case;
pub(in crate::adapter_conformance::clickhouse) const STREAM: TelemetryStream = TelemetryStream::OperationalSamples;
pub(in crate::adapter_conformance::clickhouse) const FAMILY: &[EvidenceFamily] = &[EvidenceFamily::OperationalSamples];
pub(in crate::adapter_conformance::clickhouse) const ACQUIRED_AT: &str = "2020-01-01T12:00:00.500000001Z";
pub(in crate::adapter_conformance::clickhouse) const ACTIVE_RETAINED_ROWS: &str = "9007199254740993";

pub(in crate::adapter_conformance::clickhouse) fn budget() -> EvidenceReadBudget {
    EvidenceReadBudget { page_rows: 1, ..Default::default() }
}

pub(in crate::adapter_conformance::clickhouse) fn evidence(
    case: Case,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (source, mut records) = crate::capture_fixtures::suspect_pages::suspect_page_history_evidence(case);
    if case == Case::Active {
        let [TelemetryRecord::Operational(row)] = records.as_mut_slice() else {
            panic!("expected one retained history point");
        };
        let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlSuspectPages(point))) = &mut row.body else {
            panic!("expected a retained history point");
        };
        point.row.retained_rows = culprit_model::Counter::parse(ACTIVE_RETAINED_ROWS).unwrap();
    }
    (source, records)
}

pub(in crate::adapter_conformance::clickhouse) fn assert_readback(
    case: Case,
    capture: &EvidenceCapture,
    source: &CollectionDescription,
    records: &[TelemetryRecord],
    range: &CommittedRange,
    catalog: &SchemaCatalog,
) {
    crate::capture_fixtures::suspect_pages::assert_suspect_page_history_capture(capture, source, records);
    let manifest = range.manifest();
    let schema = catalog.get(STREAM).unwrap();
    let batch = manifest.batches.iter().find(|batch| batch.stream == STREAM).unwrap();
    assert_eq!(schema.table(), "CulpritOperationalV1");
    assert_eq!(catalog.publication().table(), "CulpritPublishedRangesV1");
    assert_eq!(manifest.contract.schema_digest(), catalog.digest());
    assert_eq!(capture.range_id(), manifest.range_id);
    assert_eq!(capture.recovery_manifest_sha256(), range.manifest_digest());
    assert_eq!(capture.capture_manifest_sha256(), manifest.capture_manifest_sha256);
    assert_eq!(capture.capture(), &manifest.capture);
    assert_eq!(capture.families(), FAMILY);

    let header = capture.source().observation.snapshot().unwrap();
    assert_eq!(capture.source().source, "suspect-page-history-state");
    assert_eq!(header.dataset.qualified_name().unwrap(), "mssql.suspect-pages");
    assert_eq!(header.observed_from, "2020-01-01T12:00:00.000000000Z");
    assert_eq!(header.observed_until, "2020-01-01T12:00:01.000000000Z");
    let context = suspect_pages::recorded_context(capture.source()).unwrap();
    assert!(context.has_qualified_local_owner());
    assert_eq!(context.target.engine(), culprit_portable_roster::engine_ids::MSSQL);
    assert_eq!(context.target.database().unwrap().database, "shop");
    assert_eq!(context.database_writable, Some(true));

    let error = match case {
        Case::Denied => Some(ErrorCode::PermissionDenied),
        Case::Unsupported => Some(ErrorCode::Unsupported),
        _ => None,
    };
    let expected_rows = u32::from(error.is_none());
    let state = match case {
        Case::Denied | Case::Unsupported => SourceState::Unavailable,
        Case::Partial => SourceState::Partial,
        _ => SourceState::Collected,
    };
    assert_eq!(header.records, expected_rows);
    assert_eq!(header.sources[0].source, "suspect_pages");
    assert_eq!(header.sources[0].records, expected_rows);
    assert_eq!(header.sources[0].state, state);
    assert_eq!(header.sources[0].error_code, error);
    assert_eq!(header.sources[0].complete_scope, state == SourceState::Collected);
    assert_eq!(capture.captured_rows(STREAM), Some(expected_rows));
    assert_eq!(capture.records().len(), expected_rows as usize);
    assert_eq!(capture.metrics().queries, 2 + expected_rows);
    assert_eq!(capture.metrics().selected_rows, expected_rows);
    assert_eq!(capture.metrics().returned_rows, expected_rows);
    assert_eq!(capture.metrics().pages, expected_rows);
    assert_eq!(capture.metrics().recovery_objects, 0);

    let observations: Vec<_> = capture
        .records()
        .iter()
        .map(|record| {
            let TelemetryRecord::Operational(row) = &record.row().record else { panic!("expected operational row") };
            row
        })
        .collect();
    let read = suspect_pages::read_rows(capture.source(), &observations, capture.is_read_complete()).unwrap();
    assert!(read.read_complete);
    let Some(point) = read.rows.first() else {
        assert!(error.is_some(), "{case:?} must have one measured point");
        assert_eq!(capture.metrics().proof_bytes, 0);
        return;
    };

    let (active, retained, native_at) = match case {
        Case::Empty => ("0", "0", None),
        Case::RepairedOnly => ("0", "3", None),
        Case::Active => ("2", ACTIVE_RETAINED_ROWS, Some("2019-12-30T15:00:00.123")),
        Case::NativeTimeUnknown => ("2", "4", None),
        Case::Partial => ("2", "4", Some("2019-12-30T15:00:00.123")),
        Case::Denied | Case::Unsupported => panic!("{case:?} must have no point"),
    };
    assert_eq!(point.row.active_rows.get().to_string(), active);
    assert_eq!(point.row.retained_rows.get().to_string(), retained);
    assert_eq!(point.row.native_database_id, 7);
    assert_eq!(point.observed_at.as_str(), ACQUIRED_AT);
    assert_eq!(point.row.last_reported_time_without_offset.as_deref(), native_at);
    assert_eq!(observations[0].key, point.key);
    assert_eq!(observations[0].source, culprit_mssql::suspect_pages::SOURCE);
    assert_eq!(suspect_pages::recorded_sample(observations[0]).unwrap(), point);

    let row = &capture.records()[0];
    let receipt = &batch.rows[0];
    let proof = IndexKey::for_batch(range, &batch.batch_id, schema.digest()).unwrap();
    assert_eq!(proof.rows(), 1);
    assert_eq!(capture.metrics().proof_bytes, proof.encoded_bytes() as u64);
    assert_eq!(row.row_ordinal(), 1);
    assert_eq!(row.row_ordinal(), receipt.key.row_ordinal);
    assert_eq!(row.batch_id(), receipt.key.batch_id);
    assert_eq!(row.native_payload_sha256(), receipt.payload_digest);
    assert_eq!(row.row().payload_sha256().unwrap(), receipt.payload_digest);
    let reference = row.reference(capture.source(), capture.capture_manifest_sha256()).unwrap();
    assert_eq!(reference.row_ordinal, 0);
    assert_eq!(reference.batch_id, batch.batch_id);
    assert_eq!(reference.capture, manifest.capture);
    assert_eq!(reference.manifest_sha256, manifest.capture_manifest_sha256);
    assert_eq!(reference.source_scope_id, source.captured_range().unwrap().scope_id);
    assert_eq!(reference.native_key, receipt.native_key);
    assert_eq!(reference.payload_sha256, receipt.payload_digest);
    assert_eq!(reference.stream, STREAM);
}
