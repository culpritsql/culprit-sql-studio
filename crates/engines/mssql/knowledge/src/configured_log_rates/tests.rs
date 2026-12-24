//! What the configured limits of the log say, and what they don't.
use crate::configured_log_rates::explain;
use crate::resources::log_rates::CONFIGURED_LOG_RATES_SOURCE;
use crate::test_support::log_rates::{limits, read};
use culprit_model::coverage::StateSourceCoverage;
use culprit_model::time::canonical_time;
use culprit_model::{Counter, SectionCell, SectionStatus, message};

#[test]
fn exact_three_scopes_are_configuration_context_without_inferred_pressure_or_shared_ownership() {
    let report = explain(&read(), true).unwrap();
    assert_eq!(limits(&report), [Some("9007199254740993".into()), Some("0".into()), None]);
    assert_eq!(
        report.body.entries.iter().map(|entry| entry.title.clone()).collect::<Vec<_>>(),
        [
            message!("view.configured_log_rates.scope.workload_group").into(),
            message!("view.configured_log_rates.scope.resource_pool").into(),
            message!("view.configured_log_rates.scope.instance").into(),
        ]
    );
    assert!(report.header.limitations.contains(&message!("view.configured_log_rates.limit.components").into()));
    assert!(report.header.limitations.contains(&message!("view.configured_log_rates.limit.identity").into()));
}

#[test]
fn missing_archived_body_unavailable_and_null_values_never_become_healthy_zero() {
    let mut missing = read();
    missing.observation = None;
    let report = explain(&missing, false).unwrap();
    assert_eq!(report.value("source_rows"), Some(&Counter::new(1).into()));
    assert_eq!(report.header.observed_rows, Some(0));
    assert!(report.body.entries.is_empty());
    assert!(explain(&missing, true).is_err());
    missing.source = StateSourceCoverage::unavailable(
        CONFIGURED_LOG_RATES_SOURCE.into(),
        culprit_model::error::ErrorCode::PermissionDenied,
        None,
    );
    let report = explain(&missing, true).unwrap();
    assert_eq!(report.header.status, SectionStatus::Unavailable);
    assert!(report.body.entries.is_empty());
    let mut unknown = read();
    let point = unknown.observation.as_mut().unwrap();
    point.workload_group_bytes_per_second = None;
    point.resource_pool_bytes_per_second = None;
    let report = explain(&unknown, true).unwrap();
    assert_eq!(limits(&report), [None, None, None]);
}

#[test]
fn invalid_clock_incarnation_and_numeric_payloads_are_rejected_before_rendering() {
    for field in ["clock", "incarnation", "value"] {
        let mut read = read();
        let point = read.observation.as_mut().unwrap();
        match field {
            "clock" => point.observed_at = Some(canonical_time("2020-01-01T12:00:02Z").unwrap()),
            "incarnation" => point.database_incarnation = "another-original-database".into(),
            _ => point.instance_bytes_per_second = Some(Counter::new(i64::MAX as u64 + 1)),
        }
        assert!(explain(&read, true).is_err());
    }
}

#[test]
fn absent_native_point_clock_is_not_filled_from_read_bounds_or_used_to_discard_accessible_values() {
    let mut read = read();
    read.observation.as_mut().unwrap().observed_at = None;
    let report = explain(&read, true).unwrap();
    assert_eq!(report.value("observed_at"), Some(&SectionCell::Missing));
    assert_eq!(limits(&report)[0].as_deref(), Some("9007199254740993"));
    assert!(report.header.limitations.contains(&message!("view.configured_log_rates.limit.clock").into()));
    read.context.observed_until = "2019-12-31T12:00:00Z".into();
    assert!(explain(&read, true).is_err(), "missing point time does not erase ordering of the independent read bounds");
}
