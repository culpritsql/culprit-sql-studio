fn fixture_route(id: &str) -> crate::LocalCaptureRoute<'_> {
    crate::LocalCaptureRoute {
        id,
        generation: culprit_native_collector::collector::analytical::test_support::FIXTURE_ROUTE_GENERATION,
    }
}
use super::*;
use crate::capture_fixtures::numa_nodes::NumaNodeCase;
use crate::capture_fixtures::numa_nodes::numa_node_evidence;
use crate::{
    LocalCaptureAnalysisKind, LocalCaptureReader, LocalCaptureRequest, LocalCapturedAnalysis, OutboxCaptureReader,
};
use culprit_core::telemetry::*;
use culprit_model::limits::OperationGuard;
use culprit_native_collector::collector::analytical::test_support::LocalCaptureFixture;
use culprit_native_collector::collector::outbox::CompletedCaptureBudget;
#[tokio::test]
async fn original_node_attachment_is_idempotent_and_a_changed_same_identity_withdraws_every_measured_survivor() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    let (source, rows) = numa_node_evidence(NumaNodeCase::Exact);
    let fixture = LocalCaptureFixture::snapshot(source.clone(), rows).await;
    let reader = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let guard = OperationGuard::new(reader.timeout()).unwrap();
    let local = reader
        .analyze(LocalCaptureRequest {
            route: Some(fixture_route("local-evidence")),
            connection: "local-evidence",
            observation_id: &fixture.manifest.capture.observation_id,
            analysis: LocalCaptureAnalysisKind::Mssql(
                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::InstanceResources,
            ),
            operation: guard.handle(),
        })
        .await
        .unwrap();
    let LocalCapturedAnalysis::Snapshot(local) = local else { panic!() };
    let read = local.into_read();
    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    snapshot.identity = None;
    // A replayed attachment may precede a later observation in the persisted snapshot.
    let later = snapshot.observations.pop().expect("a separate demo observation");
    mssql::NUMA_NODES.admit(owner, read.clone()).unwrap().attach(&mut snapshot).unwrap();
    snapshot.observations.push(later);
    let before = serde_json::to_vec(&snapshot.observations).unwrap();
    mssql::NUMA_NODES.admit(owner, read.clone()).unwrap().attach(&mut snapshot).unwrap();
    assert!(serde_json::to_vec(&snapshot.observations).unwrap() == before, "a repeat reordered the snapshot");
    assert_eq!(culprit_mssql::facts::scan::SavedOriginals::NumaNodes.iter(&snapshot).count(), 1);
    let original = culprit_core::analysis::analyze_admitted(snapshot.clone(), &[], &roster, owner).unwrap();
    let client = serde_json::to_value(crate::reports::display(&original)).unwrap();
    assert_eq!(
        *crate::reports::displayed_detail(&client, "native", "numa_nodes").unwrap(),
        serde_json::to_value(original.sections.numa_nodes()).unwrap()
    );
    assert_eq!(
        original.sections.numa_nodes().unwrap()[0]
            .numa_nodes
            .as_ref()
            .unwrap()
            .context
            .as_ref()
            .unwrap()
            .native()
            .unwrap()
            .partition,
        source.partition
    );
    let mut changed = read;
    changed.read_complete = false;
    assert!(mssql::NUMA_NODES.admit(owner, changed.clone()).unwrap().attach(&mut snapshot).is_err());
    let readings = culprit_mssql::facts::scan::SavedOriginals::NumaNodes;
    let mut raw = readings.copies(&snapshot);
    raw.push(RecordedOperationalRead::Captured { read: changed });
    readings.replace_for_test(&mut snapshot, raw.clone());
    let report = culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap();
    assert_eq!(culprit_mssql::facts::scan::SavedOriginals::NumaNodes.copies(&report.snapshot), raw);
    let report = report.sections.numa_nodes().unwrap();
    assert_eq!(report[0].source_state, culprit_model::coverage::SourceState::Unavailable);
    assert!(report[0].numa_nodes.as_ref().unwrap().context.is_none());
}
