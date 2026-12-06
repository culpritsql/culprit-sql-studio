//! Controlled canonical source/rows are sealed before the existing warehouse proof reader opens them.
//! These are source-free interpretation controls, not native cost/readiness qualification.
use super::super::window_fixture::{capture_selected, case, window};
use super::{
    CollectionDescription, CollectionStop, DeliveryProblem, EvidenceCapture, MAX_COLLECTED_WINDOW_INPUTS,
    OriginalProjection, TelemetryRecord, admit_input, analyze_originals, analyze_window_originals,
};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::collected_evidence::analyze_window;
use culprit_evidence::analytical::evidence::EvidenceFamily;

mod comparison;

async fn capture(source: CollectionDescription, rows: Vec<TelemetryRecord>, sequence: u64) -> EvidenceCapture {
    capture_selected(
        source,
        rows,
        sequence,
        "2020-01-02T12:00:00Z",
        &[
            EvidenceFamily::QueryRuntime,
            EvidenceFamily::QueryWaits,
            EvidenceFamily::QueryDefinitions,
            EvidenceFamily::PlanDefinitions,
        ],
    )
    .await
}
async fn standard(hour: u32, sequence: u64) -> EvidenceCapture {
    let (source, rows) = case(hour, Some("controlled-native-database-epoch"));
    capture(source, rows, sequence).await
}

#[tokio::test]
async fn pure_window_cancellation_and_input_ceiling_refuse_output_without_reopening_originals() {
    use std::cell::Cell;
    let capture = standard(6, 1).await;
    let original = capture.verified_original().unwrap();
    let originals: [&dyn OriginalProjection<NativeProjection>; 1] = [&original];
    let calls = Cell::new(0);
    let error = analyze_originals(
        &originals,
        &window(6, 7),
        &culprit_core::analysis::Pipeline::builtin(),
        &culprit_portable_roster::builtin_roster(),
        &|| {
            calls.set(calls.get() + 1);
            if calls.get() > 2 { Err(CollectionStop::Cancelled.error()) } else { Ok(()) }
        },
    )
    .unwrap_err();
    assert_eq!(error.detail, CollectionStop::Cancelled.error().detail);
    let copies = vec![&capture; MAX_COLLECTED_WINDOW_INPUTS + 1];
    assert_eq!(analyze_window(&copies, &window(6, 7)).unwrap_err().detail, DeliveryProblem::Capacity.error().detail);
    assert!(capture.is_read_complete());
    assert_eq!(capture.records().len(), 8);
}

#[test]
fn pure_input_byte_admission_counts_the_whole_scalar_and_refuses_without_a_native_or_archive_owner() {
    let value = "private-input-canary".repeat(100);
    let mut remaining = 128;
    let error = admit_input(&value, &mut remaining).unwrap_err();
    assert_eq!(error.detail, DeliveryProblem::Capacity.error().detail);
    assert_eq!(remaining, 128);
    assert!(!serde_json::to_string(&error).unwrap().contains("private-input-canary"));
}
