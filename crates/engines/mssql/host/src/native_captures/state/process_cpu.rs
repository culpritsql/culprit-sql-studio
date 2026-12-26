use super::*;
use culprit_core::telemetry::NativeDataset;
use culprit_model::coverage::SourceState;
use culprit_mssql::own_reports::{MssqlReport, MssqlReportKind};
use culprit_mssql::resources::{
    processor::{
        MAX_MSSQL_CPU_POOLS, MSSQL_CPU_HISTORY_SOURCE, MSSQL_CPU_POOLS_SOURCE, MssqlCpuHistoryPoint, MssqlCpuPoolPoint,
    },
    processor_capture::ProcessorRead,
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{CollectionStatus, CollectionSubject, SourceShutdown};
#[tokio::test]
#[ignore = "requires the positively nonce-owned SQL Server provider fixture and private receipt directory"]
async fn owned_cpu_factory_retains_complete_native_pool_totals_and_truthful_retained_ring_availability() {
    Box::pin(capture_original_profile()).await;
}

async fn capture_original_profile() {
    let fixture = Box::pin(OwnedSourceFixture::open("culprit")).await.unwrap();
    let (member, preparation_reads, preparation_close) = Box::pin(fixture.read_application_instance()).await.unwrap();
    assert_eq!(preparation_close, SourceShutdown::Quiescent);
    assert_eq!(preparation_reads, 2);
    let mut originals = Box::new(OwnedCaptures::new(fixture.provider()).unwrap());
    let cancellation = CancellationToken::new();
    let capture = Box::pin(originals.capture_on_subject(
        CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::ProcessCpu))),
        CollectionSubject::Shared { resource: member },
        &cancellation,
    ))
    .await
    .unwrap();
    Box::pin(originals.verify_retained(&capture)).await.unwrap();
    assert_eq!(fixture.source_shutdown(), SourceShutdown::Quiescent);
    let source = capture.manifest.description.as_ref().unwrap();
    assert!(ProcessorRead::ProcessCpu.matches_source(source));
    assert_eq!(capture.manifest.status, CollectionStatus::Complete);
    assert_eq!(capture.manifest.source_queries, 9);
    assert_eq!(capture.manifest.request.budget.max_queries, 10);
    let header = source.observation.snapshot().unwrap();
    let pools = header.sources.iter().find(|coverage| coverage.source == MSSQL_CPU_POOLS_SOURCE).unwrap();
    assert_eq!(pools.state, SourceState::Collected);
    assert!(pools.complete_scope && pools.records > 0 && pools.records <= MAX_MSSQL_CPU_POOLS);
    let context = source.snapshot_read_context().unwrap();
    let rows = capture
        .records
        .iter()
        .enumerate()
        .map(|(index, row)| {
            capture.reference(index).unwrap().validate_canonical_record(source, &row.record).unwrap();
            let TelemetryRecord::Operational(row) = &row.record else { panic!() };
            row.clone()
        })
        .collect::<Vec<_>>();
    for row in rows.iter().filter(|row| row.source == MSSQL_CPU_POOLS_SOURCE) {
        let culprit_core::ObservationBody::CounterSet(sample) = &row.body else { panic!() };
        let point = MssqlCpuPoolPoint::from_original(sample, &context).unwrap();
        assert!(point.total_ms().is_some());
        assert!(sample.counters.iter().all(|counter| counter.reset == culprit_model::time::ResetMarker::Unknown));
    }
    let history = header.sources.iter().find(|coverage| coverage.source == MSSQL_CPU_HISTORY_SOURCE).unwrap();
    assert!(matches!(history.state, SourceState::Collected | SourceState::Empty));
    assert!(history.complete_scope);
    assert!(history.records <= 1);
    for row in rows.iter().filter(|row| row.source == MSSQL_CPU_HISTORY_SOURCE) {
        let culprit_core::ObservationBody::CounterSet(sample) = &row.body else { panic!() };
        let point = MssqlCpuHistoryPoint::from_original(sample, &context).unwrap();
        if point.platform() == Some("Linux") {
            assert_eq!(point.idle_percent(), None);
        }
    }
    let kind = culprit_core::EngineReportKind::Mssql(MssqlReportKind::InstanceResources);
    let report = culprit_core::retained_synthesis::operational_reports::explain_rows(kind, source, &rows, true);
    let culprit_core::EngineReport::Mssql(MssqlReport::InstanceResources(report)) = report.unwrap() else {
        panic!("the processors of this capture")
    };
    assert_eq!(report.process_cpu.as_ref().unwrap().populations.len(), 2);
    assert!(report.process_cpu_interval.is_none());
    let retained_ring_present = history.records == 1;
    save_cost_receipt(&receipt_directory(),"boxed-cpu-source",&serde_json::json!({"manifest":capture.manifest,"records":capture.records,"report":report,"preparation_reader_queries":2,"preparation_setup_query_allowance":1,"source_reader_queries":9,"source_setup_query_allowance":1,"total_paid_query_allowance":13,"retained_ring_present":retained_ring_present,"retained_ring_empty_is_not_a_sample":!retained_ring_present,"native_utilization_qualified":false,"native_cost_approved":false})).unwrap();
}

#[test]
fn original_cpu_capture_body_keeps_native_owners_off_the_poll_stack() {
    fn assert_bounded<F: std::future::Future>(_: impl FnOnce() -> F) {
        const MAX_INLINE_PHASE_BYTES: usize = 4 * 1024;
        let bytes = std::mem::size_of::<F>();
        assert!(bytes <= MAX_INLINE_PHASE_BYTES, "the original CPU capture body stores {bytes} bytes inline");
    }
    // Infer the actual future without constructing a fixture, outbox or connection.
    assert_bounded(capture_original_profile);
}
