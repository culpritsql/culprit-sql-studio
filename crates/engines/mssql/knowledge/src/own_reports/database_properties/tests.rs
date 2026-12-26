use super::super::tests::{granted_policy, redacted_policy};
use super::*;
use culprit_model::StateSourceCoverage;
use culprit_protocol::ObservationReadContext;

fn report() -> DatabasePropertiesReport {
    let point =
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../../../fixtures/database-properties.native.json"));
    let database = culprit_model::DatabaseIdentity::server(crate::ID, "sample", "private-host.invalid", 1433, None);
    let read = DatabasePropertiesRead {
        target: database.into(),
        context: ObservationReadContext::Collector {
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
        },
        source: StateSourceCoverage::collected(DATABASE_PROPERTIES_SOURCE.into(), 1),
        observation: Some(serde_json::from_str(point).unwrap()),
        read_complete: true,
    };
    explain(&read).unwrap()
}

#[test]
fn an_answer_has_the_first_settings_and_everything_that_says_which_database_answered() {
    let report = report();
    let value = shown(&report, redacted_policy());
    assert!(report.fields.len() > ENTRY_LIMIT);
    assert_eq!(value["fields"].as_array().unwrap().len(), ENTRY_LIMIT);
    assert_eq!(value["fields_omitted"], report.fields.len() - ENTRY_LIMIT);
    let origin: Vec<_> = report.origin_fields().map(|field| json!(field.key)).collect();
    let shown_origin = value["native_origin_fields"].as_array().unwrap();
    assert_eq!(shown_origin.iter().map(|field| field["key"].clone()).collect::<Vec<_>>(), origin);
    assert!(!value.to_string().contains("private-host.invalid"));
    // No setting is a value of a customer, so a grant changes nothing.
    assert_eq!(value, shown(&report, granted_policy()));
}

#[test]
fn a_report_without_the_read_says_so_and_lists_no_setting() {
    let report = missing_original(culprit_model::SourceState::Collected);
    let value = shown(&report, redacted_policy());
    assert_eq!((&value["source_state"], &value["fields"]), (&json!("partial"), &json!([])));
    assert!(text(&report).contains(&t!("view.database_properties.unavailable")));
}
