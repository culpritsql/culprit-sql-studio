//! The authenticated row and bounded statement locator survive analytical publication.
use super::{Activity, ProjectedRow, cell, project_record};
use crate::telemetry::{ActivityWait, TelemetryRecord, activity::tests::request, activity_frame::tests::source};
use culprit_evidence::analytical::schema::activity;
use serde_json::{Value, json};
fn column<'a>(output: &'a ProjectedRow, name: &str) -> &'a Value {
    Activity::FIELDS.iter().find(|field| field.name == name).unwrap().value(output).unwrap()
}

#[test]
fn activity_keeps_request_and_session_lifetimes_and_the_prepared_statement_reference() {
    let mut row = request("41");
    row.session_counters.cpu_ms = Some(culprit_model::Counter::new(9_007_199_254_740_993));
    let record = TelemetryRecord::from(row.clone());
    let mut reference = cell(&row.statement).unwrap();
    reference["pointer"] = cell(&record.definition_payloads().next().unwrap().pointer).unwrap();
    let output = project_record(&record, &source(1)).unwrap();
    activity::observations(&[]).unwrap().project(&output).unwrap();
    assert_eq!(column(&output, "SessionCpuMs"), "9007199254740993");
    assert_eq!(column(&output, "RequestCpuMs"), "0");
    assert_eq!(column(&output, "ActivityFacts")["statement"], reference);
    assert_eq!(output.get("DefinitionPayloads").unwrap()[0], reference);
    let values = cell(&output).unwrap();
    let culprit_protocol::DecodedProjection::Record(restored) = crate::telemetry::publication::decode_record(
        &source(1),
        culprit_protocol::TelemetryStream::ActivityObservations,
        values.as_object().unwrap(),
    )
    .unwrap() else {
        panic!()
    };
    assert_eq!(*restored, record);
    assert_eq!(column(&output, "WaitOwners"), &Value::Null);
    assert_eq!(column(&output, "WaitingOnLock"), &Value::Null);
}

#[test]
fn empty_wait_details_differ_from_an_absent_wait_and_absent_request_counters() {
    let mut row = request("42");
    row.request_counters = None;
    row.waiting_on_lock = Some(false);
    row.wait = Some(ActivityWait {
        class: None,
        identified_resources: vec![],
        native_type: Some("IO".into()),
        elapsed_ms: Some(culprit_model::Counter::new(0)),
        owners: vec![],
        resources: None,
    });
    let output = project_record(&TelemetryRecord::from(row), &source(1)).unwrap();
    assert_eq!(column(&output, "WaitResources"), &json!([]));
    assert_eq!(column(&output, "WaitOwners"), &json!([]));
    assert_eq!(column(&output, "WaitingOnLock"), &Value::Bool(false));
    assert_eq!(column(&output, "WaitElapsedMs"), "0");
    assert_eq!(column(&output, "RequestCpuMs"), &Value::Null);
}
