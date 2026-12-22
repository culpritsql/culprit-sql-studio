use super::{Decoded, EvidenceGapReason, NativeFact, Operational, PayloadInventory, TelemetryStream};
use crate::analytical::payloads::PayloadRetention::Preview;
use crate::analytical::schema::{ProjectedRow, capture::DefinitionInventory, facts::ObjectVersion};
use culprit_model::MeasurementScope;
use culprit_protocol::ObservedSourceId;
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
    let Decoded::Record(tuning) = payloads.fact_data(TelemetryStream::TuningObservations, |_, _| panic!()).unwrap()
    else {
        panic!()
    };
    assert_eq!(*tuning, json!({"source":"source","fact":data}));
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
