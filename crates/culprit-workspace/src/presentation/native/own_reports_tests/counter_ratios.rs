use super::*;
use crate::capture_fixtures::counter_ratios::{CounterRatioCase, counter_ratio_evidence};
use culprit_mssql_portable::reports::performance::CounterRatioReport;

fn report(case: CounterRatioCase) -> CounterRatioReport {
    let (source, records) = counter_ratio_evidence(case);
    own_reports::counter_ratios::explained(&source, &records)
}

fn words(report: &CounterRatioReport) -> String {
    text(own_reports::counter_ratios::finished(report.clone()))
}

#[test]
fn counter_ratio_text_keeps_exact_native_values_original_clock_and_every_aggregate_qualification() {
    let report = report(CounterRatioCase::Exact);
    let text = words(&report);
    assert!(text.contains("9007199254740993"));
    assert!(!text.contains("9007199254740992"));
    assert!(text.contains("99.99%"));
    assert!(text.contains("2020-01-01T12:00:00.5Z"));
    assert!(text.contains("actual-native-cache-object"));
    for limitation in &report.limitations {
        assert!(text.contains(limitation));
    }
    assert!(!text.contains("fixture.invalid"));
}

#[test]
fn missing_negative_zero_and_permission_states_are_distinct_and_never_manufacture_a_percentage() {
    assert!(words(&report(CounterRatioCase::ZeroNumerator)).contains("0.00%"));
    assert!(words(&report(CounterRatioCase::Negative)).contains("-1"));
    for case in [
        CounterRatioCase::ZeroBase,
        CounterRatioCase::MissingBase,
        CounterRatioCase::MissingBoth,
        CounterRatioCase::Negative,
        CounterRatioCase::OutsideSubset,
        CounterRatioCase::PermissionDenied,
    ] {
        let report = report(case);
        let text = words(&report);
        assert!(!text.contains("100.00%"));
        assert!(!text.contains("0.00%"));
        assert!(text.contains(&report.summary));
    }
}
