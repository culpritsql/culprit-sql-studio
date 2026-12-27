use super::super::{render_granted_fixture_report, render_redacted_fixture_report};
use super::HistoricalSourceOverhead;
use crate::reports::fixtures::ReportFixture;
use culprit_core::{RecordedSourceAcquisition, SourceOverheadEvidence};
use culprit_model::{CaptureIdentity, plan::digest};
use culprit_protocol::CollectionStatus;
fn report() -> culprit_core::Report {
    serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.report.json")))
        .unwrap()
}
fn cached() -> HistoricalSourceOverhead {
    HistoricalSourceOverhead::Available {
        manifest_sha256: digest(b"foreign-cached-body").into(),
        report: Box::new(
            crate::source_overhead::explain(&SourceOverheadEvidence {
                capture: CaptureIdentity { observation_id: "cached-opaque".into(), revision: None },
                engine: None,
                source: None,
                status: CollectionStatus::Complete,
                started_at: "2020-01-01T00:00:00Z".into(),
                finished_at: Some("2020-01-01T00:00:01Z".into()),
                source_queries: Some(7),
                read_metrics: None,
            })
            .unwrap(),
        ),
    }
}
#[test]
fn saved_metadata_projection_reinterprets_original_markers_without_trusting_cached_prose_or_current_scan_identity() {
    let mut report = report();
    report.put_shared_fixture(culprit_core::SharedDetail::SourceAcquisitions(vec![cached()]));
    report.snapshot.set_source_acquisitions(vec![RecordedSourceAcquisition::Unavailable {
        reason: culprit_model::message!("view.source_overhead.initial_missing"),
    }]);
    let value = render_granted_fixture_report(&report).unwrap();
    assert_eq!(value["source_acquisitions"][0]["kind"], "unavailable");
    assert_eq!(value["source_acquisitions"][0]["reason"], culprit_model::t!("view.source_overhead.initial_missing"));
    assert!(value["source_acquisitions"][0].get("report").is_none());
    assert!(!value.to_string().contains("2020-01-01"));
}
#[test]
fn cached_available_metadata_without_original_cannot_supply_measurements_and_unrequested_history_is_absent() {
    let mut report = report();
    report.snapshot.clear_source_acquisitions();
    report.put_shared_fixture(culprit_core::SharedDetail::SourceAcquisitions(vec![cached()]));
    let value = render_granted_fixture_report(&report).unwrap();
    assert_eq!(value["source_acquisitions"][0]["kind"], "unavailable");
    assert_eq!(value["source_acquisitions"][0]["reason"], culprit_model::t!("view.source_overhead.invalid_saved"));
    assert!(!value.to_string().contains("cached-opaque"));
    report.put_shared_fixture(culprit_core::SharedDetail::SourceAcquisitions(Vec::new()));
    let value = render_granted_fixture_report(&report).unwrap();
    assert!(value.get("source_acquisitions").is_none());
}

#[test]
fn saved_waits_keep_the_acquisition_gap_without_repeating_the_recorded_failure() {
    let mut report = report();
    let marker = "private-acquisition-7af9";
    report.snapshot.set_source_acquisitions(vec![RecordedSourceAcquisition::Unavailable { reason: marker.into() }]);
    let value = render_redacted_fixture_report(&report).unwrap();
    let gap = &value["source_acquisitions"][0];
    assert_eq!(gap["kind"], "unavailable");
    assert_eq!(gap["historical_context"], true);
    assert_eq!(gap["reason"], culprit_model::t!("view.source_overhead.invalid_saved"));
    assert!(!value.to_string().contains(marker));
    let granted = render_granted_fixture_report(&report).unwrap();
    assert_eq!(granted["source_acquisitions"][0]["reason"], marker);
}
