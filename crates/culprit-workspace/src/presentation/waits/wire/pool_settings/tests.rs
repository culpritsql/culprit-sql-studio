use super::*;
use crate::capture_fixtures::pool_settings::PoolSettingsCase;
use crate::capture_fixtures::pool_settings::pool_settings_evidence;
use crate::reports::mssql::PoolSettingsReport;
use culprit_model::disclosure::QueryAccess;

struct GrantedAccess;
impl QueryAccess for GrantedAccess {
    fn allows_original_sql(&self, _: &culprit_model::EngineId) -> bool {
        true
    }
}

fn redacted_policy() -> SqlDisclosure {
    let engine =
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    SqlDisclosure::redacted(engine)
}

fn granted_policy() -> SqlDisclosure {
    let engine =
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    SqlDisclosure::at_publication(engine, &GrantedAccess)
}

fn report(case: PoolSettingsCase) -> PoolSettingsReport {
    let (source, rows) = pool_settings_evidence(case);
    let rows = rows
        .iter()
        .map(|row| {
            let culprit_core::telemetry::TelemetryRecord::Setting(row) = row else { panic!() };
            row
        })
        .collect::<Vec<_>>();
    culprit_core::analysis::pool_settings::explain(culprit_core::analysis::pool_settings::PoolSettingsEvidence {
        source: &source,
        observations: &rows,
        read_complete: true,
    })
    .unwrap()
}
#[test]
fn compact_pool_configuration_keeps_native_units_null_and_zero_without_raw_member_proof() {
    for case in PoolSettingsCase::ALL {
        let report = report(case);
        let redacted = value(&report, redacted_policy());
        let granted = value(&report, granted_policy());
        assert_eq!(redacted["scope"], "pool");
        assert_eq!(redacted["member_database"], culprit_model::REDACTED_PLACEHOLDER);
        assert!(!redacted.to_string().contains("recorded-member"));
        assert!(!redacted.to_string().contains("pool-logical-server"));
        assert_eq!(granted["member_database"], "recorded-member");
        if case == PoolSettingsCase::SingleDatabase {
            assert_eq!(redacted["target_scope"], "database");
            assert!(redacted["pool"].is_null());
        }
        assert_eq!(redacted["fields"].as_array().unwrap().len(), report.fields.len());
        if case == PoolSettingsCase::Exact {
            assert_eq!(redacted["fields"][0]["native_value"], "0");
            assert!(redacted["fields"][3]["value"].is_null());
            assert_eq!(redacted["observed_at"], "2026-11-01T00:00:02Z");
        }
        for value in [&redacted, &granted] {
            for private in [
                "logical_database_guid",
                "physical_database_guid",
                "11111111-1111-1111-1111-111111111111",
                "manifest_sha256",
                "qualifiers",
            ] {
                assert!(!value.to_string().contains(private), "{private}");
            }
        }
    }
}
#[test]
fn compact_pool_fields_text_and_limitations_are_bounded_even_for_extra_supplied_report_fields() {
    let mut report = report(PoolSettingsCase::Exact);
    report.fields.extend(report.fields.clone());
    report.fields[0].explanation = "x".repeat(5000);
    report.limitations = vec!["l".repeat(5000); 12];
    report.verify = "v".repeat(5000);
    for policy in [redacted_policy(), granted_policy()] {
        let value = value(&report, policy);
        assert_eq!(value["fields"].as_array().unwrap().len(), 6);
        assert_eq!(value["fields_available"], 12);
        assert_eq!(value["fields_limited"], true);
        assert_eq!(value["limitations"].as_array().unwrap().len(), 8);
        assert_eq!(value["fields"][0]["explanation"].as_str().unwrap().chars().count(), 1025);
        assert_eq!(value["verify"].as_str().unwrap().chars().count(), 1025);
    }
}
#[test]
fn withdrawn_original_does_not_publish_a_known_zero_native_population_or_recover_owner_clocks() {
    let report = culprit_mssql::resources::pool::settings::report::unavailable(&culprit_model::message!(
        "view.pool_settings.sharing_withheld"
    ));
    let value = value(&report, redacted_policy());
    assert!(value["native_rows"].is_null() && value["pool"].is_null() && value["original_read_bounds"].is_null());
    assert!(value["fields"].as_array().unwrap().is_empty());
    assert_eq!(value["source_state"], "unavailable");
}

#[test]
fn pool_settings_masks_non_numeric_field_values_under_redacted_policy() {
    let mut report = report(PoolSettingsCase::Exact);
    assert!(report.fields.len() >= 2);
    report.fields[0].native_value = Some("canary_pool_native_val".into());
    report.fields[0].value = Some("canary_pool_display_val".into());
    report.fields[1].native_value = Some("100".into());
    report.fields[1].value = Some("100".into());

    let granted = value(&report, granted_policy());
    assert_eq!(granted["fields"][0]["native_value"], "canary_pool_native_val");
    assert_eq!(granted["fields"][0]["value"], "canary_pool_display_val");

    let redacted = value(&report, redacted_policy());
    assert_eq!(redacted["fields"][0]["native_value"], "…");
    assert_eq!(redacted["fields"][0]["value"], "…");
    assert!(!redacted.to_string().contains("canary_pool_native_val"));
    assert!(!redacted.to_string().contains("canary_pool_display_val"));
    assert_eq!(redacted["fields"][1]["native_value"], "100");
    assert_eq!(redacted["fields"][1]["value"], "100");
}
