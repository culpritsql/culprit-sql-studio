use super::*;
use crate::capture_fixtures::yugabyte_nodes::{NODE, Node, node_reading};
use culprit_core::{EngineReport, EngineReportKind};
use culprit_model::limits::OperationGuard;
use culprit_yugabyte_knowledge::own_reports::{YugabyteReport, YugabyteReportKind};

/// The capture has several sources. This report is about one of them and needs no other.
#[tokio::test]
async fn the_nodes_of_a_saved_capture_are_shown_without_a_server() {
    let at = ["2020-01-01T12:00:00Z", "2020-01-01T12:00:01Z"];
    let (source, records) = node_reading(at, Ok(&[Node(NODE, 1 << 30, 0.875)]));
    let fixture = LocalCaptureFixture::snapshot(source, records).await;
    let reader = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let operation = OperationGuard::new(reader.timeout()).unwrap();
    let result = reader
        .analyze(LocalCaptureRequest {
            route: Some(fixture_route("local-evidence")),
            connection: "local-evidence",
            observation_id: &fixture.manifest.capture.observation_id,
            analysis: LocalCaptureAnalysisKind::Engine(EngineReportKind::Yugabyte(YugabyteReportKind::NodeResources)),
            operation: operation.handle(),
        })
        .await
        .unwrap();
    let LocalCapturedAnalysis::Snapshot(analysis) = result else { panic!("a snapshot") };
    let LocalSnapshotReport::Engine(EngineReport::Yugabyte(YugabyteReport::NodeResources(report))) = analysis.report()
    else {
        panic!("another report")
    };
    let [node] = report.nodes.as_slice() else { panic!("{:?}", report.nodes) };
    assert_eq!((node.node.as_str(), node.host_memory_available_bytes), (NODE, Some((1u64 << 30) as f64)));
    let public = crate::presentation::local_capture::native_snapshot(&analysis).unwrap();
    assert_eq!(public["nodes"][0]["node"], NODE);
}
