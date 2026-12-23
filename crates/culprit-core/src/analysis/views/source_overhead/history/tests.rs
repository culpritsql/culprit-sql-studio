use super::super::explain_snapshot as explain;
use crate::{CapturedSourceAcquisition, SourceAcquisitionSeal, SourceOverheadCaptureSummary, telemetry::*};
use crate::{HistoricalSourceOverhead, RecordedSourceAcquisition, SnapshotDraft as Snapshot};
use culprit_model::{CaptureIdentity, CaptureRevision, error_detail::CollectionStop, plan::digest};
use culprit_protocol::CollectionStatus;
fn snapshot() -> Snapshot {
    serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json"))).unwrap()
}
fn original() -> Box<CapturedSourceAcquisition> {
    Box::new(
        CapturedSourceAcquisition::captured(
            digest(b"original"),
            SourceAcquisitionSeal::Sealed,
            SourceOverheadCaptureSummary {
                capture: CaptureIdentity {
                    observation_id: "a".repeat(32),
                    revision: Some(CaptureRevision {
                        outbox_id: "b".repeat(32),
                        owner_epoch: "1".into(),
                        sequence: "1".into(),
                    }),
                },
                engine: None,
                status: CollectionStatus::Incomplete(CollectionStop::SourceUnavailable),
                started_at: "2020-01-01T00:00:00Z".into(),
                finished_at: Some("2020-01-01T00:00:01Z".into()),
                source_queries: Some(7),
                read_metrics: Some(ReadWorkSummary {
                    connection_work: None,
                    native_session_work: None,
                    active_tasks: 0,
                    untracked_tasks: 7,
                    templates: vec![],
                }),
            },
        )
        .unwrap(),
    )
}
#[test]
fn failed_route_history_keeps_original_clocks_unknown_identity_and_cost_qualification_after_current_scan_drift() {
    let mut snapshot = snapshot();
    snapshot.identity = None;
    snapshot.connection = "another-current-route".into();
    snapshot.set_source_acquisitions(vec![RecordedSourceAcquisition::Captured { read: original() }]);
    let original = snapshot.source_acquisitions().cloned().collect::<Vec<_>>();
    let reports = explain(&snapshot);
    let [HistoricalSourceOverhead::Available { report, .. }] = reports.as_slice() else { panic!() };
    assert_eq!(report.evidence.engine, None);
    assert_eq!(report.evidence.source_queries, Some(7));
    assert_eq!(report.evidence.started_at, "2020-01-01T00:00:00Z");
    assert!(report.limitations.contains(&culprit_model::t!("view.source_overhead.limit.historical")));
    assert!(report.limitations.contains(&culprit_model::t!("view.source_overhead.limit.incomplete")));
    assert!(report.limitations.contains(&culprit_model::t!("view.source_overhead.limit.native")));
    assert!(report.native_interval.is_none());
    assert_eq!(snapshot.source_acquisitions().cloned().collect::<Vec<_>>(), original);
}
#[test]
fn a_shared_scan_keeps_what_reading_the_source_cost() {
    let mut snapshot = snapshot();
    snapshot.set_source_acquisitions(vec![RecordedSourceAcquisition::Captured { read: original() }]);
    let shared = crate::test_support::shared(&snapshot);
    assert_eq!(
        shared.source_acquisitions().cloned().collect::<Vec<_>>(),
        snapshot.source_acquisitions().cloned().collect::<Vec<_>>()
    );
}
