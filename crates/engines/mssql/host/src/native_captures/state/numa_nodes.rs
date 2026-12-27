use super::*;
use culprit_core::telemetry::NativeDataset;
use culprit_model::{MeasurementScope, coverage::SourceState};
use culprit_mssql::own_reports::{MssqlReport, MssqlReportKind};
use culprit_mssql::resources::numa_nodes::NumaNodeRead;
use culprit_mssql::resources::{numa_nodes::MssqlNumaNodePoint, processor_capture::ProcessorRead};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::instance::MssqlNumaNodeKind;
use culprit_protocol::{CollectionStatus, CollectionSubject, SourceShutdown};
#[tokio::test]
#[ignore = "requires the positively nonce-owned SQL Server provider fixture and private receipt directory"]
async fn owned_numa_node_factory_retains_both_native_populations_through_sealed_outbox_without_pressure_or_database_attribution()
 {
    let fixture = OwnedSourceFixture::open("culprit").await.unwrap();
    let (member, preparation_reads, preparation_close) = Box::pin(fixture.read_application_instance()).await.unwrap();
    assert_eq!(preparation_close, SourceShutdown::Quiescent);
    assert_eq!(preparation_reads, 2);
    let mut originals = Box::new(OwnedCaptures::new(fixture.provider()).unwrap());
    let cancellation = CancellationToken::new();
    let captured = Box::pin(originals.capture_on_subject(
        CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::NumaNodes))),
        CollectionSubject::Shared { resource: member },
        &cancellation,
    ))
    .await
    .unwrap();
    originals.verify_retained(&captured).await.unwrap();
    let description = captured.manifest.description.as_ref().unwrap();
    assert!(ProcessorRead::NumaNodes.matches_source(description));
    assert_eq!(captured.manifest.status, CollectionStatus::Complete);
    // Reader SQL is10; the possible session SET occupies the same declared11 total, not a free extra slot.
    assert_eq!(captured.manifest.source_queries, 10);
    assert_eq!(captured.manifest.request.budget.max_queries, 11);
    assert_eq!(fixture.source_shutdown(), SourceShutdown::Quiescent);
    let header = description.observation.snapshot().unwrap();
    for kind in MssqlNumaNodeKind::ALL {
        let coverage = header.sources.iter().find(|source| source.source == kind.source()).unwrap();
        assert_eq!(coverage.state, SourceState::Collected);
        assert!(coverage.records > 0 && coverage.complete_scope);
        for row in captured
            .records
            .iter()
            .filter(|row| matches!(&row.record,TelemetryRecord::Operational(record) if record.source==kind.source()))
        {
            let TelemetryRecord::Operational(record) = &row.record else { panic!() };
            let culprit_core::ObservationBody::CounterSet(sample) = &record.body else { panic!() };
            let point = MssqlNumaNodePoint::from_sample(sample).unwrap();
            assert_eq!(point.kind(), kind);
            assert_eq!(sample.scope, MeasurementScope::Server);
        }
    }
    let rows = captured
        .records
        .iter()
        .map(|row| match &row.record {
            TelemetryRecord::Operational(row) => row.clone(),
            _ => panic!(),
        })
        .collect::<Vec<_>>();
    let kind = culprit_core::EngineReportKind::Mssql(MssqlReportKind::NumaNodes);
    let report = culprit_core::retained_synthesis::operational_reports::explain_rows(kind, description, &rows, true);
    let culprit_core::EngineReport::Mssql(MssqlReport::NumaNodes(reports)) = report.unwrap() else {
        panic!("the nodes of this capture")
    };
    let [report] = reports.as_slice() else { panic!("one capture is one report") };
    assert_eq!(report.numa_nodes.as_ref().unwrap().populations.len(), 2);
    assert!(report.groups.is_empty() && report.observed_at.is_none() && report.native_populations_complete.is_none());
    save_cost_receipt(&receipt_directory(),"numa-node-source",&serde_json::json!({"manifest":captured.manifest,"records":captured.records,"report":report,
        "preparation_reader_queries":preparation_reads,"preparation_setup_query_allowance":1,"source_reader_queries":10,"source_setup_query_allowance":1,"total_paid_query_allowance":14,"preparation_shutdown":format!("{preparation_close:?}"),"native_cost_approved":false})).unwrap();
}
