use super::super::tests::{context, granted_policy, redacted_policy};
use super::*;
use culprit_model::{
    MeasurementScope, Metric,
    coverage::SourceState,
    i18n::ReportText,
    native_counters::{CounterNature, CounterUnit},
    time::ResetMarker,
};
use culprit_mssql_portable::reports::performance::{
    PerformanceCounterAvailability, PerformanceCounterEntry, PerformanceCounterFamily,
};
use culprit_protocol::ObservationReadContext;

fn report() -> PerformanceCounterReport {
    PerformanceCounterReport {
        population: PerformanceCounterPopulation::SharedServer,
        native_database_id: None,
        database: None,
        context: None,
        native_source: None,
        source_state: Some(SourceState::Partial),
        source_reason: Some(ReportText::display_only("private-native-failure-transcript")),
        read_complete: Some(false),
        native_observations: Some(1),
        observed_observations: 1,
        native_counter_rows: Some(12),
        observed_counter_rows: 12,
        presented_counter_rows: 12,
        entries_limited: false,
        missing_fields: vec![Metric::text("missing field", "unknown")],
        title: message!("view.performance_counters.title").into(),
        summary: "partial".into(),
        limitations: vec!["shared server, no owner".into()],
        ratios: None,
        entries: (0..12)
            .map(|index| PerformanceCounterEntry {
                resource_governor: None,
                observation_key: "private-native-parent".into(),
                counter_key: format!("private-native-key-{index}"),
                field: "granted_workspace".into(),
                family: PerformanceCounterFamily::WorkspaceMemory,
                family_label: "workspace".into(),
                availability: PerformanceCounterAvailability::Observed,
                native_object: "private-native-object".into(),
                native_name: "private-native-name".into(),
                native_instance: Some("private-native-instance".into()),
                native_type: Some("65792".into()),
                observed_at: Some("2020-01-01T12:00:00Z".into()),
                scope: MeasurementScope::Server,
                nature: CounterNature::Gauge,
                unit: CounterUnit::Kibibytes,
                reset: ResetMarker::Unknown,
                raw_value: "9007199254740993".into(),
                metric: Metric::text("workspace", "9007199254740993 KiB"),
                explanation: "not pressure".into(),
            })
            .collect(),
    }
}

#[test]
fn an_answer_has_the_first_counters_with_exact_numbers_and_no_native_label() {
    let value = shown(&report(), redacted_policy());
    assert_eq!(value["entries"].as_array().unwrap().len(), ENTRY_LIMIT);
    assert_eq!(value["entries_limited"], true);
    assert_eq!(value["native_counter_rows"], 12);
    assert_eq!(value["presented_counter_rows"], 12);
    assert_eq!(value["returned_counter_rows"], ENTRY_LIMIT);
    assert_eq!(value["read_complete"], false);
    let text = value.to_string();
    assert!(text.contains("9007199254740993 KiB"));
    assert!(!text.contains("private-native"));
    assert!(!text.contains("native_type"));
}

/// Nobody has to look for a second field that says why there are no counters.
#[test]
fn counters_that_could_not_be_read_say_so_themselves_and_give_no_number() {
    let reason = message!("view.performance_counters.invalid");
    for (population, name) in [
        (PerformanceCounterPopulation::SharedServer, "shared-server"),
        (PerformanceCounterPopulation::SelectedDatabase, "selected-database"),
    ] {
        let report = unavailable(population, &reason);
        let value = shown(&report, redacted_policy());
        assert_eq!((&value["population"], &value["source_state"]), (&json!(name), &json!("unavailable")));
        assert!(value["entries"].as_array().unwrap().is_empty());
        for field in ["database", "native_database_id", "read_bounds", "native_counter_rows"] {
            assert!(value[field].is_null(), "{field}");
        }
        assert!(value["summary"].as_str().unwrap().contains(&reason.render()));
        assert!(text(&report).contains(&reason.render()));
    }
}

#[test]
fn an_answer_about_one_database_keeps_the_time_of_its_read_and_not_the_address() {
    let mut counters = report();
    counters.population = PerformanceCounterPopulation::SelectedDatabase;
    counters.database = Some("original-database".into());
    counters.native_database_id = Some("7".into());
    counters.context = Some(ObservationReadContext::Native { context: Box::new(context()) });
    let value = shown(&counters, redacted_policy());
    assert_eq!(value["population"], "selected-database");
    assert_eq!(value["database"], "original-database");
    assert_eq!(value["read_bounds"]["observed_from"], "2020-01-01T00:00:00Z");
    assert_eq!(value["read_bounds"]["observed_until"], "2020-01-01T00:00:01Z");
    let text = value.to_string();
    assert!(!text.contains("private-native") && !text.contains("private-host.invalid"));
    // No counter is a value of a customer, so a grant changes nothing.
    assert_eq!(value, shown(&counters, granted_policy()));
}
