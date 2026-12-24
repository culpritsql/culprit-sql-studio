use crate::reports::page_reads::{PageServerReadAvailability, PageServerReadStatistics, PageServerReadSummary};
use culprit_model::NativeIdentity;

fn statistics() -> PageServerReadStatistics {
    PageServerReadStatistics {
        availability: PageServerReadAvailability::Available,
        average_pages: Some(12.5),
        last_pages: Some("9007199254740993".into()),
        minimum_pages: Some("0".into()),
        maximum_pages: Some(i64::MAX.to_string()),
        standard_deviation_pages: Some(1.25),
    }
}

#[test]
fn native_float_and_exact_bigint_statistics_survive_without_becoming_elapsed_or_inclusive_totals() {
    let value = statistics();
    assert!(value.is_valid());
    let encoded = serde_json::to_value(&value).unwrap();
    assert_eq!(encoded["last_pages"], "9007199254740993");
    assert_eq!(encoded["maximum_pages"], i64::MAX.to_string());
    assert_eq!(encoded["average_pages"], 12.5);
    assert_eq!(serde_json::from_value::<PageServerReadStatistics>(encoded).unwrap(), value);
}

#[test]
fn malformed_integer_or_float_statistics_do_not_become_unknown_or_zero() {
    for native in ["", "-1", "00", "+1", "1.0", "1e3", "9223372036854775808"] {
        let mut value = statistics();
        value.last_pages = Some(native.into());
        assert!(!value.is_valid(), "{native}");
    }
    for native in [-0.5, f64::NAN, f64::INFINITY] {
        let mut value = statistics();
        value.average_pages = Some(native);
        assert!(!value.is_valid());
    }
}

#[test]
fn derived_plan_statistics_cannot_choose_a_last_or_pool_native_standard_deviations() {
    let mut values = statistics();
    let mut summary = PageServerReadSummary::Derived {
        native_fragments: "2".into(),
        executions: "9007199254740993".into(),
        execution_type: Some("0".into()),
        statistics: Box::new(values.clone()),
    };
    assert!(!summary.is_valid());
    values.last_pages = None;
    values.standard_deviation_pages = None;
    summary = PageServerReadSummary::Derived {
        native_fragments: "2".into(),
        executions: "9007199254740993".into(),
        execution_type: Some("0".into()),
        statistics: Box::new(values.clone()),
    };
    assert!(summary.is_valid());
    for native_fragments in ["0", "1", "02", "18446744073709551615"] {
        assert!(
            !PageServerReadSummary::Derived {
                native_fragments: native_fragments.into(),
                executions: "9007199254740993".into(),
                execution_type: Some("0".into()),
                statistics: Box::new(values.clone())
            }
            .is_valid()
        );
    }
    assert!(
        PageServerReadSummary::NativeFragment {
            native: Some(NativeIdentity::new("17")),
            executions: "9007199254740993".into(),
            statistics: Box::new(statistics())
        }
        .is_valid()
    );
    assert!(
        !PageServerReadSummary::Derived {
            native_fragments: "2".into(),
            executions: "9007199254740993".into(),
            execution_type: None,
            statistics: Box::new(values)
        }
        .is_valid()
    );
}
