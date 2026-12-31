//! Compare the original operating records with their independent native file oracle.

use super::*;
use culprit_core::source_id;
use culprit_model::coverage::SourceState;
use culprit_protocol::{CollectionStatus, SourceShutdown};

#[tokio::test]
#[ignore = "requires positively nonce-owned loopback SQL Server2022/16 and private receipt directory; no MI or old-version native qualification"]
async fn owned_database_files_log_io_and_versions_retain_one_local_generation_without_a_global_incarnation() {
    Box::pin(capture_native_file_census()).await;
}
async fn capture_native_file_census() {
    let fixture = Box::pin(OwnedSourceFixture::open("culprit")).await.unwrap();
    let expected = Box::pin(fixture.file_oracle()).await;
    assert_eq!(expected.major, 16, "this positive exercises the existing owned SQL Server2022 fixture");
    assert!(expected.data_files > 0 && expected.log_files > 0, "owned fixture must expose real data and log files");
    let mut originals = Box::new(OwnedCaptures::new(fixture.provider()).unwrap());
    let captured = Box::pin(
        originals.capture(CollectionSelection::plain_snapshot(SnapshotDataset::Operational), &CancellationToken::new()),
    )
    .await
    .unwrap();
    Box::pin(originals.verify_retained(&captured)).await.unwrap();
    assert_eq!(fixture.source_shutdown(), SourceShutdown::Quiescent);
    assert_eq!(captured.manifest.status, CollectionStatus::Complete);
    assert!(
        (22..=23).contains(&captured.manifest.source_queries),
        "same profile/context/clocks, six admitted native families and final roster; ADR-disabled omits its one stats read: {}",
        captured.manifest.source_queries
    );
    assert!(captured.manifest.source_queries < 24, "include the existing separately reserved setup allowance");
    let source = captured.source().unwrap();
    let context = source.snapshot_read_context().unwrap();
    assert!(context.has_qualified_local_owner());
    assert!(source.target.database().unwrap().incarnation.is_none());
    assert_eq!(context.database_writable, Some(true), "the counters of a database say whether it can be written to");
    let header = source.observation.snapshot().unwrap();
    let files = header.sources.iter().find(|source| source.source == source_id::FILE_CAPACITY).unwrap();
    assert_eq!(files.state, SourceState::Collected);
    assert!(files.complete_scope && files.records > 0);
    for name in
        [source_id::LOG_CAPACITY, source_id::FILE_LATENCY, culprit_mssql::read_sources::resources::VERSION_STORE.id]
    {
        let coverage = header.sources.iter().find(|source| source.source == name).unwrap();
        assert_eq!(coverage.state, SourceState::Collected, "{name}: {coverage:?}");
        assert!(coverage.complete_scope && coverage.records > 0);
    }
    let persistent = header
        .sources
        .iter()
        .find(|source| source.source == culprit_mssql::read_sources::resources::PERSISTENT_VERSION_STORE.id)
        .unwrap();
    assert!(
        matches!(persistent.state, SourceState::Collected | SourceState::NotApplicable),
        "ADR native state: {persistent:?}"
    );
    assert_eq!(persistent.records, if persistent.state == SourceState::Collected { 1 } else { 0 });
    let admitted = [
        source_id::FILE_CAPACITY,
        source_id::LOG_CAPACITY,
        source_id::FILE_LATENCY,
        culprit_mssql::read_sources::resources::VERSION_STORE.id,
        culprit_mssql::read_sources::resources::PERSISTENT_VERSION_STORE.id,
        source_id::SEQUENCE_CAPACITY,
        culprit_mssql::catalog::database_properties::DATABASE_PROPERTIES_SOURCE,
    ];
    assert!(
        header
            .sources
            .iter()
            .filter(|source| !admitted.contains(&source.source.as_str()))
            .all(|source| source.state == SourceState::Unavailable
                && source.error_code == Some(culprit_model::ErrorCode::Unsupported))
    );
    let mut rows = Vec::new();
    for (position, record) in captured.records.iter().enumerate() {
        captured.reference(position).unwrap().validate_canonical_record(source, &record.record).unwrap();
        let TelemetryRecord::Operational(row) = &record.record else { panic!("native original file row") };
        assert!(admitted.contains(&row.source.as_str()));
        if let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::mssql::MssqlFact::FileIo(file),
        )) = &row.body
        {
            assert_eq!(file.native_database_id, expected.database_id);
            assert_eq!(file.scope, culprit_model::resources::FileScope::Database);
            assert_eq!(file.database.as_deref(), Some(fixture.database()));
        }
        rows.push(row.clone());
    }
    let read = StorageRead::from_source(source, &rows, true).unwrap();
    let report = culprit_mssql::resources::space::report::explain(&read).unwrap();
    assert_eq!(
        report.source_state,
        SourceState::Collected,
        "native log usage and file-catalog allocation keep independent populations"
    );
    let summary = report.file_summary.as_ref().unwrap();
    assert_eq!(summary.source_state, SourceState::Collected);
    assert_eq!(summary.native_database_id.as_deref(), Some(expected.database_id.as_str()));
    assert_eq!(summary.data_file_count, Some(expected.data_files));
    assert_eq!(summary.log_file_count, Some(expected.log_files));
    assert_eq!(summary.data_allocated_bytes.as_deref(), Some(expected.data_bytes.as_str()));
    assert_eq!(summary.log_catalog_allocated_bytes.as_deref(), Some(expected.log_catalog_bytes.as_str()));
    save_cost_receipt(
        &receipt_directory(),
        "boxed-database-file-census",
        &serde_json::json!({
            "manifest": captured.manifest,
            "records": captured.records,
            "storage": report,
            "source_reader_queries": captured.manifest.source_queries,
            "source_reader_query_ceiling": 23,
            "source_setup_query_allowance": 1,
            "independent_fixture_oracle_reader_queries": 1,
            "independent_fixture_oracle_setup_query_allowance": 1,
            "total_paid_query_allowance": 26,
            "persistent_version_source_native_state":persistent.state,
            "oracle_clock_is_not_the_original_source_clock": true,
            "catalog_log_allocation_is_not_effective_log_capacity": true,
            "native_cost_approved": false,
            "automatic_qualification": false,
        }),
    )
    .unwrap();
}

#[test]
fn actual_owned_file_capture_future_has_a_bounded_inline_frame() {
    fn assert_bounded<F: std::future::Future>(_: impl FnOnce() -> F) {
        const MAX_INLINE_PHASE_BYTES: usize = 4096;
        assert!(
            std::mem::size_of::<F>() <= MAX_INLINE_PHASE_BYTES,
            "actual file-capture future stores {} bytes inline",
            std::mem::size_of::<F>()
        );
    }
    assert_bounded(capture_native_file_census);
}
