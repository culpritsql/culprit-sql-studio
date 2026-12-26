//! Manufactured retained-history states shared by SDK, local originals and both physical codecs.
use super::{
    CollectionDescription, RowReceipt, SnapshotDataset, SourceObservation, TelemetryRecord, retained_suspect_pages,
    suspect_page_context, suspect_page_observation, suspect_page_sample,
};
use crate::capture_fixtures::{
    assert_operational_capture,
    performance_counters::database::{DatabasePerformanceCounterCase, database_performance_counter_evidence},
};
use culprit_core::evidence::{CommittedRange, EvidenceCapture, NativeProjection};
use culprit_core::telemetry::NativeDataset;
use culprit_evidence::{
    analytical::evidence::EvidenceFamily,
    original_projection::{admit_records_in, validate_native_records},
};
use culprit_model::coverage::StateSourceCoverage;
use culprit_mssql::suspect_pages::CAPTURE_SOURCE as SUSPECT_PAGES_CAPTURE;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{EXPORT_FORMAT_VERSION, REPRESENTATION_VERSION, SourcePartition, TelemetryStream};

pub use culprit_core::telemetry::fixture::cases::SuspectPageHistoryCase;

use culprit_core::telemetry::fixture::cases::ACQUISITION_TIME;
/// The handoff to meaning is the authenticated projection, never the fixture's planted native rows.
pub fn verify_readback<'a>(
    case: SuspectPageHistoryCase,
    capture: &'a EvidenceCapture,
    range: &CommittedRange,
) -> NativeProjection<'a> {
    let (source, rows) = suspect_page_history_evidence(case);
    assert_suspect_page_history_capture(capture, &source, &rows);
    let manifest = range.manifest();
    let [batch] = manifest.batches.as_slice() else { panic!("one original batch") };
    assert_eq!(batch.stream, TelemetryStream::OperationalSamples);
    assert_eq!(capture.families(), [EvidenceFamily::OperationalSamples]);
    assert_eq!(capture.range_id(), manifest.range_id);
    assert_eq!(capture.recovery_manifest_sha256(), range.manifest_digest());
    assert_eq!(capture.capture_manifest_sha256(), manifest.capture_manifest_sha256);
    assert_eq!(capture.capture(), &manifest.capture);
    assert_eq!(capture.collected_from(), manifest.collected_from);
    assert_eq!(capture.collected_until(), manifest.collected_until);
    assert_eq!(capture.reference_coverage(), &manifest.reference_coverage);
    assert_eq!(capture.captured_rows(batch.stream), Some(batch.rows.len() as u32));
    assert_eq!(capture.metrics().recovery_objects, 0);
    assert_eq!(capture.metrics().recovery_bytes, 0);

    let original = capture.verified_original().unwrap();
    assert_eq!(original.original().source_scope_id, source.captured_range().unwrap().scope_id);
    assert_eq!(original.records().len(), batch.rows.len());
    let owner = source.target.engine();
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&owner)).unwrap();
    let rows = || original.records().iter().map(|record| record.row());
    validate_native_records(original.source(), rows()).unwrap();
    admit_records_in(original.source(), rows(), &roster).unwrap();
    for (verified, receipt) in capture.records().iter().zip(&batch.rows) {
        assert_eq!(verified.batch_id(), batch.batch_id);
        assert_eq!(verified.row_ordinal(), receipt.key.row_ordinal);
        assert_eq!(verified.native_payload_sha256(), receipt.payload_digest);
        assert_eq!(RowReceipt::from_export(verified.row(), verified.row_ordinal()).unwrap(), *receipt);
    }
    for (index, row) in original.records().iter().enumerate() {
        let reference = original.reference(index).unwrap();
        assert_eq!(reference.row_ordinal, index as u32);
        assert_eq!(reference.payload_sha256, row.native_payload_sha256());
    }
    original
}

pub fn suspect_page_history_section(case: SuspectPageHistoryCase) -> culprit_model::GenericSection {
    let (source, records) = suspect_page_history_evidence(case);
    let observations =
        records.iter().map(|record| record.operational().expect("suspect-page original")).collect::<Vec<_>>();
    let read = culprit_core::telemetry::retained_suspect_pages(&source, &observations, true).unwrap();
    culprit_mssql::suspect_pages::from_retained(&read).unwrap()
}

pub fn suspect_page_history_evidence(case: SuspectPageHistoryCase) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, _) = database_performance_counter_evidence(DatabasePerformanceCounterCase::Denied);
    let SourceObservation::Snapshot {
        mut snapshot,
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::DatabasePerformanceCountersScope {
                native_database,
                database_writable,
            })),
        ..
    } = source.observation
    else {
        unreachable!()
    };
    let native_database = Box::new(
        (*native_database)
            .qualified("database_guid", "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb")
            .qualified("recovery_fork_guid", "cccccccc-1111-2222-3333-dddddddddddd")
            .qualified("database_file_guid", "eeeeeeee-1111-2222-3333-ffffffffffff"),
    );
    let SourcePartition::InstanceLocal { epoch, .. } = &mut source.partition else { unreachable!() };
    *epoch = Some(native_database.key().unwrap());
    let unavailable = matches!(case, SuspectPageHistoryCase::Denied | SuspectPageHistoryCase::Unsupported);
    let rows = if let Some((active, total)) = case.counts() {
        let point = culprit_mssql::suspect_pages::sample(
            culprit_mssql::suspect_pages::SuspectPageRow {
                database: "shop".into(),
                native_database_id: native_database.id.parse().unwrap(),
                database_writable: Some(true),
                active_rows: culprit_model::Counter::parse(active).unwrap(),
                retained_rows: culprit_model::Counter::parse(total).unwrap(),
                last_reported_time_without_offset: case.native_time().map(str::to_owned),
                pages: Vec::new(),
            },
            culprit_model::UtcInstant::parse(ACQUISITION_TIME).unwrap(),
        )
        .unwrap();
        vec![TelemetryRecord::Operational(suspect_page_observation(point))]
    } else {
        Vec::new()
    };
    snapshot.dataset = SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::SuspectPages));
    snapshot.records = rows.len() as u32;
    snapshot.sources = vec![if unavailable {
        StateSourceCoverage::unavailable(
            culprit_core::source_id::SUSPECT_PAGES.into(),
            if case == SuspectPageHistoryCase::Denied {
                culprit_model::error::ErrorCode::PermissionDenied
            } else {
                culprit_model::error::ErrorCode::Unsupported
            },
            None,
        )
    } else {
        StateSourceCoverage::observed(
            culprit_core::source_id::SUSPECT_PAGES.into(),
            1,
            case != SuspectPageHistoryCase::Partial,
        )
    }];
    source.source = SUSPECT_PAGES_CAPTURE.into();
    source.observation = SourceObservation::engine_snapshot(
        snapshot,
        culprit_core::facts::MssqlFact::SuspectPagesScope { native_database, database_writable },
    );
    assert!(source.partition_is_consistent());
    (source, rows)
}
pub fn assert_suspect_page_history_capture(
    capture: &culprit_core::evidence::EvidenceCapture,
    source: &CollectionDescription,
    rows: &[TelemetryRecord],
) {
    assert_operational_capture(capture, source, rows);
    let context = suspect_page_context(capture.source()).unwrap();
    assert_eq!(context.target, source.target);
    assert_eq!(context.partition, source.partition);
    let native = source.observation.snapshot().unwrap();
    assert_eq!(context.observed_from, native.observed_from);
    assert_eq!(context.observed_until, native.observed_until);
    assert_eq!(context.database_writable, Some(true));
    for row in capture.records() {
        let exported = row.row();
        assert_eq!(
            (exported.format_version, exported.representation_version),
            (EXPORT_FORMAT_VERSION, REPRESENTATION_VERSION)
        );
        let TelemetryRecord::Operational(row) = &exported.record else { panic!() };
        let point = suspect_page_sample(row).unwrap();
        assert_eq!(retained_suspect_pages(source, &[row], true).unwrap().rows.as_slice(), std::slice::from_ref(point));
        assert_eq!(point.observed_at.as_str(), ACQUISITION_TIME);
        assert_eq!(row.source, culprit_core::source_id::SUSPECT_PAGES);
        assert_eq!(row.key, point.key);
    }
}
