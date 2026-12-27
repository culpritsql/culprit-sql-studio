use super::{MAX_PREVIEW_BYTES, PayloadInventory, PayloadRetention::Preview, PreparedPayloads, Reference, whole_text};
use crate::analytical::schema::ProjectedRow;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable, digest};
use culprit_protocol::{DecodedProjection as Decoded, DefinitionContentKind, DefinitionReference, EvidenceGapReason};
use serde_json::{Map, Value, json};

#[test]
fn withholding_a_private_focus_keeps_sibling_locators_and_their_order() {
    let paths = ["/statement", "/focus", "/focus/activity/plan", "/focus_key", "/work/focus"];
    let references = paths
        .into_iter()
        .map(|location| Reference { location: location.into(), public: json!({"pointer":location}) })
        .collect();
    let mut prepared = PreparedPayloads { references };
    prepared.withhold_subtree("/focus");
    prepared.withhold_subtree("/focus");
    let mut row = ProjectedRow::default();
    prepared.append_to(&mut row).unwrap();
    assert_eq!(
        row.get("DefinitionPayloads").unwrap(),
        &json!([
            {"pointer":"/statement"}, {"pointer":"/focus_key"}, {"pointer":"/work/focus"},
        ])
    );
}

const POINTER: &str = "/record/data/statement";

fn statement(payload: &DefinitionPayload) -> DefinitionReference<'_> {
    DefinitionReference { kind: DefinitionContentKind::Sql, pointer: POINTER.into(), payload }
}

fn published(payload: &DefinitionPayload) -> Map<String, Value> {
    let mut document = json!({"record":{"data":{"statement": payload}}});
    let prepared = PreparedPayloads::prepare(&mut document, std::iter::once(statement(payload)), Preview).unwrap();
    let mut row = ProjectedRow::default();
    prepared.append_to(&mut row).unwrap();
    let mut values = serde_json::to_value(row).unwrap().as_object().unwrap().clone();
    assert_eq!(document.pointer(POINTER), Some(&values["DefinitionPayloads"][0]));
    let data = document["record"]["data"].take();
    values.insert("Details".into(), data.clone());
    values.insert("ActivityFacts".into(), data);
    values
}

#[test]
fn unavailable_and_complete_payloads_restore_only_at_the_declared_location() {
    for payload in [
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted },
        DefinitionPayload::from_redacted_text("é".repeat(MAX_PREVIEW_BYTES / 2)),
    ] {
        let values = published(&payload);
        let reference = &values["DefinitionPayloads"][0];
        assert!(reference.get("text").is_none());
        let inventory = PayloadInventory::from_row(&values, Preview).unwrap();
        inventory.validate(std::iter::once(statement(&payload))).unwrap();
        assert!(inventory.validate(std::iter::empty()).is_err());
        let Decoded::Record(decoded) = inventory.definition(POINTER).unwrap() else { panic!() };
        assert_eq!(*decoded, payload);
        let Decoded::Record(data) = inventory.restore_details(&values["Details"], "/record/data").unwrap() else {
            panic!()
        };
        assert_eq!(*data, json!({"statement":payload}));
        let Decoded::Record(activity) = inventory.activity_facts().unwrap() else { panic!() };
        assert_eq!(activity, data);
        assert!(inventory.definition("/record/data/plan").is_err());
        assert!(inventory.restore_details(&values["Details"], "/record/dat").is_err());
    }
}

#[test]
fn partial_code_points_are_withheld_and_truncated_previews_require_recovery() {
    let prefix = "a".repeat(MAX_PREVIEW_BYTES - 1);
    let payload = DefinitionPayload::from_redacted_text(format!("{prefix}é"));
    let values = published(&payload);
    let reference = &values["DefinitionPayloads"][0];
    assert_eq!(reference["bytes"], MAX_PREVIEW_BYTES + 1);
    assert_eq!(reference["preview"], prefix);
    assert_eq!(reference["preview_truncated"], true);
    let inventory = PayloadInventory::from_row(&values, Preview).unwrap();
    assert!(matches!(
        inventory.definition(POINTER).unwrap(),
        Decoded::Unavailable(EvidenceGapReason::DetailInRecovery)
    ));
    assert!(matches!(
        inventory.restore_details(&values["Details"], "/record/data").unwrap(),
        Decoded::Unavailable(EvidenceGapReason::DetailInRecovery)
    ));
}

#[test]
fn conflicting_copies_and_invalid_lengths_fail_before_native_receipt_matching() {
    let payload = DefinitionPayload::from_redacted_text("é".into());
    let mut values = published(&payload);
    values["Details"]["statement"]["preview"] = json!("x");
    values["ActivityFacts"]["statement"] = Value::Null;
    let inventory = PayloadInventory::from_row(&values, Preview).unwrap();
    assert!(inventory.restore_details(&values["Details"], "/record/data").is_err());
    assert!(inventory.activity_facts().is_err());
    values["DefinitionPayloads"][0]["bytes"] = json!(1);
    assert!(PayloadInventory::from_row(&values, Preview).unwrap().definition(POINTER).is_err());
    values["DefinitionPayloads"][0]["bytes"] = json!(2);
    values["DefinitionPayloads"][0]["preview"] = json!("xy");
    assert!(matches!(
        PayloadInventory::from_row(&values, Preview).unwrap().definition(POINTER).unwrap(),
        Decoded::Unavailable(EvidenceGapReason::NativeRepresentationRequired)
    ));
    let duplicate = values["DefinitionPayloads"][0].clone();
    values["DefinitionPayloads"].as_array_mut().unwrap().push(duplicate);
    assert!(PayloadInventory::from_row(&values, Preview).is_err());
}

#[test]
fn embedded_references_require_the_declared_document_path() {
    let payload = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
    assert!(
        PreparedPayloads::prepare(&mut json!({"record":{}}), std::iter::once(statement(&payload)), Preview).is_err()
    );
}

/// A row keeps the text of a whole batch, and what an idle session ran last, apart from that of a statement.
#[test]
fn an_activity_row_restores_each_text_where_the_row_keeps_it() {
    let payload = DefinitionPayload::from_redacted_text("SELECT ?; SELECT ?".into());
    let values = |place: &str| {
        let mut document = json!({"record":{"data":{
            "code":{"content":{"text": payload, "other": payload}}, "previous":{"text": payload, "code":{"content":{"text": payload}}},
        }}});
        let field = DefinitionReference {
            kind: DefinitionContentKind::Sql,
            pointer: format!("/record/data{place}").into(),
            payload: &payload,
        };
        let prepared = PreparedPayloads::prepare(&mut document, std::iter::once(field), Preview).unwrap();
        let mut row = ProjectedRow::default();
        prepared.append_to(&mut row).unwrap();
        let mut values = serde_json::to_value(row).unwrap().as_object().unwrap().clone();
        values.insert("ActivityFacts".into(), document["record"]["data"].take());
        values
    };
    for place in ["/code/content/text", "/previous/text", "/previous/code/content/text"] {
        let row = values(place);
        let Decoded::Record(facts) = PayloadInventory::from_row(&row, Preview).unwrap().activity_facts().unwrap()
        else {
            panic!()
        };
        assert_eq!(facts.pointer(place), Some(&serde_json::to_value(&payload).unwrap()));
    }
    let elsewhere = values("/code/content/other");
    assert!(PayloadInventory::from_row(&elsewhere, Preview).unwrap().activity_facts().is_err());
}

#[test]
fn only_a_complete_preview_with_the_original_digest_can_stand_for_the_sql() {
    let text = "SELECT 'é'";
    let complete =
        json!({"preview": text, "preview_truncated":false, "bytes":text.len(), "sha256":digest(text.as_bytes())});
    assert_eq!(whole_text(&complete).unwrap(), Some(text));
    let mut changed = complete.clone();
    changed["preview"] = json!("SELECT 'á'");
    assert!(whole_text(&changed).is_err());
    let mut truncated = complete;
    truncated["preview_truncated"] = json!(true);
    assert!(whole_text(&truncated).is_err());
    truncated["preview"] = json!("SELECT");
    assert_eq!(whole_text(&truncated).unwrap(), None);
    truncated["preview_truncated"] = json!(false);
    assert!(whole_text(&truncated).is_err());
}
