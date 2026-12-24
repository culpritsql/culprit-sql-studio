use super::*;
use crate::reports::fixtures::{ReportFixture, set_section};
use culprit_model::{
    MeasurementScope, Metric,
    coverage::{SourceOutcome, SourceState},
    time::ResetMarker,
};
use culprit_protocol::reports::wait_counter_report::WaitCounterEntry;
use culprit_protocol::{
    ObservationReadContext, reports::wait_counter_report::WaitCounterReport, wait_semantics::WaitCounterObservation,
};
fn wait_report() -> WaitCounterReport {
    WaitCounterReport {
        context: Some(ObservationReadContext::Collector {
            observed_from: "2026-11-21T00:00:01.000000001Z".into(),
            observed_until: "2026-11-21T00:00:02.000000009Z".into(),
        }),
        sources: vec![SourceOutcome {
            source: culprit_model::SourceId::parse("waits").expect("a valid source identifier"),
            state: SourceState::Partial,
            reason: None,
        }],
        read_complete: false,
        native_rows: 30,
        observed_rows: 30,
        presented_rows: 30,
        entries_limited: false,
        title: culprit_model::message!("view.wait_counters.title").into(),
        summary: culprit_model::t!("view.wait_counters.summary.partial"),
        limitations: vec![culprit_model::t!("view.pool_waits.original")],
        entries: (0..30)
            .map(|index| WaitCounterEntry {
                observation: WaitCounterObservation {
                    source: "waits".into(),
                    wait_type: format!("NATIVE_{index}"),
                    mechanism: None,
                    scope: MeasurementScope::Pool,
                    reset: ResetMarker::Unknown,
                    waiting_tasks_count: culprit_model::Counter::new(9_007_199_254_740_993),
                    wait_time_ms: culprit_model::Counter::new(7),
                    signal_wait_time_ms: culprit_model::Counter::new(2),
                    max_wait_time_ms: culprit_model::Counter::new(4),
                },
                resource_wait_time_ms: Some(culprit_model::Counter::new(5)),
                issues: vec![],
                title: format!("NATIVE_{index}"),
                explanation: culprit_model::t!("view.wait_counters.entry.explanation"),
                metrics: vec![Metric::text("native", "9007199254740993")],
            })
            .collect(),
    }
}
#[test]
fn compact_waits_keep_original_pool_scope_exact_counts_clocks_partiality_and_bounded_entries() {
    let report = wait_report();
    let value = value(&report);
    assert_eq!(value["entries"].as_array().unwrap().len(), ENTRY_LIMIT);
    assert_eq!(value["native_rows"], 30);
    assert_eq!(value["entries_limited"], true);
    assert_eq!(value["sources"][0]["state"], "partial");
    assert_eq!(value["read_complete"], false);
    assert_eq!(value["entries"][0]["scope"], "pool");
    assert_eq!(value["entries"][0]["waiting_tasks_count"], "9007199254740993");
    assert_eq!(value["entries"][0]["reset"]["kind"], "unknown");
    assert_eq!(value["original_read_bounds"]["until"], "2026-11-21T00:00:02.000000009Z");
    assert_eq!(value["limitations"][0], report.limitations[0]);
    assert!(value["context"].is_null());
    assert!(value["entries"][0]["reference"].is_null());
}
#[test]
fn missing_wait_explanation_retains_unavailable_marker_in_normal_mcp_waits_instead_of_silence() {
    let mut report: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    report.put_shared_fixture(culprit_core::SharedDetail::WaitCounters(Box::new(wait_report())));
    let mut response = json!({});
    attach(&mut response, &report);
    assert!(response["wait_counters"].is_object());
    set_section!(report, Shared::WaitCounters, None);
    report.snapshot.record_unavailable_evidence(
        culprit_core::source_id::WAITS,
        culprit_model::message!("view.wait_counters.invalid"),
    );
    let mut response = json!({});
    attach(&mut response, &report);
    assert_eq!(response["wait_counters_unavailable"], culprit_model::t!("view.wait_counters.invalid"));
    assert!(response["wait_counters"].is_null());
}
