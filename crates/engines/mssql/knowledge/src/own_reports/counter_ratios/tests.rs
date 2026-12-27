use super::super::tests::redacted_policy;
use super::*;
use culprit_model::{
    MeasurementScope, Metric,
    coverage::SourceState,
    i18n::ReportText,
    native_counters::{CounterRatioIssue, CounterRatioKind},
};
use culprit_mssql_portable::reports::performance::CounterRatioEntry;

fn report() -> CounterRatioReport {
    CounterRatioReport {
        source_state: Some(SourceState::Partial),
        source_reason: Some(ReportText::display_only("private-native-failure-transcript")),
        read_complete: false,
        declared_ratios: 25,
        presented_ratios: 25,
        entries_limited: false,
        title: message!("view.counter_ratios.title").into(),
        summary: t!("view.counter_ratios.summary.partial"),
        limitations: vec![t!("view.counter_ratios.limit.aggregate")],
        entries: (0..25)
            .map(|n| CounterRatioEntry {
                observation_key: format!("private-native-reference-{n}"),
                kind: CounterRatioKind::LocalSsdCacheHit,
                scope: MeasurementScope::Server,
                observed_at: Some("2020-01-01T12:00:00.5Z".into()),
                native_object: Some("private-native-counter-owner".into()),
                native_instance: Some("private-native-instance".into()),
                issues: vec![CounterRatioIssue::MissingBase],
                title: t!("view.counter_ratios.local_ssd.title"),
                explanation: t!("view.counter_ratios.issue.missing_base"),
                metrics: vec![Metric::text(t!("view.counter_ratios.metric.numerator"), "9007199254740993")],
            })
            .collect(),
    }
}

#[test]
fn an_answer_has_the_first_ratios_with_exact_numbers_and_no_native_label() {
    let ratio = shown(&report(), redacted_policy());
    assert_eq!(ratio["entries"].as_array().unwrap().len(), MAX_COUNTER_RATIO_ENTRIES);
    assert_eq!(ratio["declared_ratios"], 25);
    assert_eq!(ratio["presented_ratios"], MAX_COUNTER_RATIO_ENTRIES);
    assert_eq!(ratio["entries_limited"], true);
    assert_eq!(ratio["source_state"], "partial");
    assert_eq!(ratio["read_complete"], false);
    let text = ratio.to_string();
    assert!(text.contains("9007199254740993"));
    assert!(!text.contains("private-native"));
}
