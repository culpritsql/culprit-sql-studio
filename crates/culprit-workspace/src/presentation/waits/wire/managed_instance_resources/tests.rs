use super::*;
use crate::capture_fixtures::managed_instance_resources::ManagedInstanceResourceCase;
use crate::capture_fixtures::managed_instance_resources::managed_instance_resource_report as report;
use culprit_model::coverage::SourceState;
use culprit_model::i18n::ReportText;
fn granted_policy() -> SqlDisclosure {
    let engine =
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    super::super::granted_policy_for(engine)
}

fn redacted_policy() -> SqlDisclosure {
    let engine =
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    SqlDisclosure::redacted(engine)
}

#[test]
fn compact_mi_history_preserves_native_interval_totals_nullable_values_and_independent_coverage() {
    for case in ManagedInstanceResourceCase::ALL {
        let report = report(case);
        let value = value(&report, granted_policy());
        assert_eq!(value["scope"], "shared-instance-history");
        assert_eq!(value["source_state"], serde_json::to_value(report.source_state).unwrap());
        assert_eq!(value["from"], "2020-01-01T06:00:00Z");
        assert_eq!(value["observed_at"], "2020-01-01T06:10:00Z");
        for private in [
            "current_reader",
            "private-current-machine",
            "private-current-instance",
            "private-current-process",
            "manifest_sha256",
            "payload_sha256",
            "positions",
        ] {
            assert!(!value.to_string().contains(private), "{private}");
        }
        if case == ManagedInstanceResourceCase::Complete {
            assert_eq!(value["intervals"][0]["fields"][4]["native_value"], "9007199254740993");
            assert_eq!(value["intervals"][0]["fields"][5]["native_value"], "9223372036854775807");
        }
    }
}
#[test]
fn compact_history_bounds_unicode_and_whole_withdrawal_without_known_zero_or_a_stale_value() {
    let mut report = report(ManagedInstanceResourceCase::Complete);
    report.intervals[0].fields[8].value = Some("🌿".repeat(3000));
    report.intervals.extend(report.intervals.clone());
    report.intervals.extend(report.intervals.clone());
    let value = value(&report, granted_policy());
    assert_eq!(value["intervals"].as_array().unwrap().len(), 3);
    assert_eq!(value["intervals"][0]["fields"][8]["value"].as_str().unwrap().chars().count(), 1024);
    assert!(!value.to_string().contains('�'));
    report.source_state = SourceState::Unavailable;
    assert!(super::value(&report, granted_policy())["intervals"].as_array().unwrap().is_empty());
    let report = culprit_mssql::resources::managed_instance::report::unavailable(&culprit_model::message!(
        "view.mi_resources.invalid"
    ));
    let value = super::value(&report, granted_policy());
    assert!(value["native_rows"].is_null());
    assert!(value["recorded_rows"].is_null());
    assert!(value["observed_at"].is_null());
    assert!(value["from"].is_null());
}

#[test]
fn redacted_mi_history_names_the_instance_and_withholds_a_reason_that_nobody_worded() {
    let mut report = report(ManagedInstanceResourceCase::Complete);
    report.intervals[0].fields[7].missing_reason =
        Some(culprit_model::message!("view.mi_resources.field_permission").into());
    report.intervals[0].fields[8].value = Some("shop-instance".into());
    report.intervals[0].fields[8].missing_reason = Some(ReportText::display_only("CANARY_MI_MISSING_REASON"));
    let value = value(&report, redacted_policy());
    assert_eq!(value["intervals"][0]["fields"][4]["native_value"], "9007199254740993");
    assert_eq!(value["intervals"][0]["fields"][5]["native_value"], "9223372036854775807");
    assert_eq!(
        value["intervals"][0]["fields"][7]["missing_reason"],
        culprit_model::t!("view.mi_resources.field_permission")
    );
    assert_eq!(value["intervals"][0]["fields"][8]["value"], "shop-instance");
    assert!(!value.to_string().contains("CANARY_MI_MISSING_REASON"));
}
