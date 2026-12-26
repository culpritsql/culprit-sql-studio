use super::ActivityEvidence;
use crate::telemetry::CapturedActivity;
use crate::telemetry::activity::tests;
use culprit_model::NativeIdentity;
use culprit_model::StateSourceCoverage;
use culprit_protocol::{ActivityPopulation, ActivitySnapshotDescription, collector_fleet::ActivityPolicy};

fn description(records: u32, complete: bool) -> ActivitySnapshotDescription {
    ActivitySnapshotDescription {
        database_writable: None,
        epoch: Some("native-process-epoch".into()),
        observed_from: "2020-01-01T06:00:00Z".into(),
        at: "2020-01-01T06:00:00.100000Z".into(),
        observed_until: "2020-01-01T06:00:00.200000Z".into(),
        scope: culprit_model::MeasurementScope::Database,
        population: ActivityPopulation::ClientBackends,
        native_rows: records,
        counted: Default::default(),
        observations: records,
        coverage: StateSourceCoverage::observed("activity".into(), records, complete),
    }
}

#[test]
fn quiet_and_short_wait_baselines_do_not_require_an_incident_policy_or_condition() {
    let mut ordinary = tests::request("1");
    ordinary.elapsed_ms = Some(culprit_model::Counter::new(10));
    assert!(ordinary.conditions(&ActivityPolicy::default()).is_empty());
    assert!(ActivityEvidence::validate(&[ordinary]).is_ok());
    assert!(description(1, true).is_valid());
    assert!(description(0, true).is_valid());
    let value = serde_json::to_value(description(1, true)).unwrap();
    for removed in ["policy", "qualifying", "uncertain", "blocking_edges", "details", "complete_scope"] {
        assert!(value.get(removed).is_none(), "{removed} is not a native baseline fact");
    }
}

#[test]
fn unknown_transactions_and_statement_context_do_not_become_measured_zero_or_idle_ownership() {
    let mut row = tests::request("1");
    row.open_transactions = None;
    row.statement_identity = Some(NativeIdentity::new("native-statement").qualified("source", "native-metadata"));
    assert!(row.is_valid());
    let encoded = serde_json::to_value(&row).unwrap();
    assert!(encoded["open_transactions"].is_null());
    row.idle = true;
    row.key.request = None;
    row.request_counters = None;
    assert!(!row.is_valid(), "a current-statement reference cannot name an idle previous batch");
    row.statement_identity = None;
    assert!(row.is_valid());
}
