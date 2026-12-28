use super::{Deadlock, Decoded, EvidenceGapReason, NativeFact, Operational, PayloadInventory, TelemetryStream};
use crate::analytical::payloads::PayloadRetention::Preview;
use crate::analytical::schema::{ProjectedRow, capture::DefinitionInventory, facts::ObjectVersion};
use culprit_model::{
    MeasurementScope,
    deadlock::{DeadlockPattern, DeadlockProcess, DeadlockResource, LockHolder},
    plan::digest,
};
use culprit_protocol::{DeadlockEvent, ObservedSourceId};
use serde_json::{Value, json};

fn projected(mut row: ProjectedRow) -> Value {
    DefinitionInventory { definition_payloads: json!([]) }.append_to(&mut row).unwrap();
    serde_json::to_value(row).unwrap()
}

#[test]
fn object_facts_keep_the_version_and_do_not_rebind_observation_references() {
    let mut row = ProjectedRow::default();
    let data = json!({"kind":"catalog","data":{"column":"count"}});
    NativeFact::from_tagged(&data, "source", "locator").unwrap().append_to(&mut row).unwrap();
    ObjectVersion { definition_version: json!("generation-2") }.append_to(&mut row).unwrap();
    let values = projected(row);
    let payloads = PayloadInventory::from_row(values.as_object().unwrap(), Preview).unwrap();
    let Decoded::Record(object) = payloads.fact_data(TelemetryStream::ObjectDefinitions, |_, _| panic!()).unwrap()
    else {
        panic!()
    };
    assert_eq!(*object, json!({"source":"source","fact":data,"key":"locator","version":"generation-2"}));
    let Decoded::Record(replication) =
        payloads.fact_data(TelemetryStream::ReplicationSamples, |_, _| panic!()).unwrap()
    else {
        panic!()
    };
    assert_eq!(*replication, json!({"source":"source","fact":data}));
    assert!(payloads.fact_data(TelemetryStream::TuningObservations, |_, _| panic!()).is_err());

    let mut own_row = ProjectedRow::default();
    let own = json!({"engine":"third","fact":{"kind":"tuning","data":{"column":"count"}}});
    NativeFact::from_own(&own, "source", "locator").unwrap().append_to(&mut own_row).unwrap();
    let own_values = projected(own_row);
    let own_payloads = PayloadInventory::from_row(own_values.as_object().unwrap(), Preview).unwrap();
    let Decoded::Record(tuning) = own_payloads.fact_data(TelemetryStream::TuningObservations, |_, _| panic!()).unwrap()
    else {
        panic!()
    };
    assert_eq!(*tuning, json!({"source":"source","fact":own}));
}

#[test]
fn operational_facts_restore_only_inline_observations_and_propagate_reference_failures() {
    let mut row = ProjectedRow::default();
    let body = json!({"kind":"engine","data":{"engine":"third","fact":{"kind":"point","data":{"locator":"7"}}}});
    Operational::from_tagged(
        &body,
        &ObservedSourceId::from("source"),
        &MeasurementScope::Database,
        "",
        json!({"identity":{"id":"point"},"coverage":null}),
    )
    .unwrap()
    .append_to(&mut row)
    .unwrap();
    let mut values = projected(row);
    let payloads = PayloadInventory::from_row(values.as_object().unwrap(), Preview).unwrap();
    let Decoded::Record(observation) = payloads
        .fact_data(TelemetryStream::OperationalSamples, |kind, details| {
            assert_eq!(kind, "third:point");
            assert_eq!(details["locator"], "7");
            *details = json!({"original":"local"});
            Ok(())
        })
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(observation["body"]["data"]["fact"]["data"], json!({"original":"local"}));
    assert_eq!(observation["identity"], json!({"id":"point"}));
    assert!(observation.get("coverage").is_none());
    assert!(observation.get("key").is_none());
    assert!(payloads.fact_data(TelemetryStream::OperationalSamples, |_, _| Err(super::invalid())).is_err());
    values["DetailState"] = json!("recovery-object");
    values["Details"] = Value::Null;
    let payloads = PayloadInventory::from_row(values.as_object().unwrap(), Preview).unwrap();
    assert!(matches!(
        payloads.fact_data(TelemetryStream::OperationalSamples, |_, _| panic!()).unwrap(),
        Decoded::Unavailable(EvidenceGapReason::DetailInRecovery)
    ));
}

/// Whoever reads the answer about a deadlock gets its row checked like every other, so the row has to come back exactly.
#[test]
fn a_deadlock_comes_back_from_its_row_unless_the_row_has_only_a_part_of_it() {
    let holder = |process: &str| LockHolder { process: process.into(), mode: Some("X".into()) };
    let process = |id: &str, victim, statement: Option<String>| DeadlockProcess {
        id: id.into(),
        session: Some("61".into()),
        victim,
        statement,
        ..Default::default()
    };
    let resource = DeadlockResource {
        id: "keylock1".into(),
        kind: "keylock".into(),
        object: Some("dbo.Orders".into()),
        index: None,
        holders: vec![holder("p2")],
        waiters: vec![holder("p1")],
    };
    let event = |statement: String, resources| DeadlockEvent {
        position: digest(b"event"),
        file_id: digest(b"file"),
        file_offset: "18446744073709551615".into(),
        graph_ordinal: 2,
        at: "2026-11-11T06:00:00Z".into(),
        processes: vec![process("p1", true, Some(statement)), process("p2", false, None)],
        resources,
        pattern: DeadlockPattern::Cycle,
    };
    let row = |event: &DeadlockEvent| {
        let mut row = ProjectedRow::default();
        Deadlock::from_event(event).unwrap().append_to(&mut row).unwrap();
        serde_json::to_value(row).unwrap()
    };
    let read = |event: &DeadlockEvent| Deadlock::decode(row(event).as_object().unwrap()).unwrap();
    for statement in ["UPDATE dbo.Orders SET total = ?".to_owned(), "UPDATE dbo.Orders SET ü = ?, ".repeat(3_000)] {
        let known = event(statement, vec![resource.clone()]);
        let Decoded::Record(found) = read(&known) else { panic!("the row has all of it") };
        assert_eq!(*found, known);
        let mut other = row(&known);
        other["Details"]["processes"][0]["statement"]["preview"] = json!("DELETE FROM dbo.Orders");
        assert!(Deadlock::decode(other.as_object().unwrap()).is_err(), "this isn't the text that was recorded");
    }
    // A graph without room still names both sessions, both locks and the beginning of each statement.
    let large = row(&event("x".repeat(200_000), vec![resource.clone()]));
    let shown = &large["Details"]["processes"][0]["statement"];
    assert_eq!(
        (&large["DetailState"], &shown["bytes"], &shown["preview_truncated"]),
        (&json!("inline"), &json!(200_000), &json!(true))
    );
    assert_eq!(
        (shown["preview"].as_str().unwrap().len(), &large["Details"]["resources"][0]["object"]),
        (1_024, &json!("dbo.Orders"))
    );

    let named = |name: String| DeadlockResource { object: Some(name), ..resource.clone() };
    for part in
        [event("x".repeat(200_000), vec![resource.clone()]), event("x".into(), vec![named("x".repeat(200_000))])]
    {
        assert!(matches!(read(&part), Decoded::Unavailable(EvidenceGapReason::DetailInRecovery)));
    }
}
