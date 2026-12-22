use super::{PlanDefinition, QueryDefinition};
use crate::analytical::{
    payloads::{PayloadInventory, PayloadRetention, PreparedPayloads},
    schema::ProjectedRow,
};
use culprit_model::{
    identity::{NativePlanIdentity, NativeQueryIdentity},
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    workload::StatementOrigin,
};
use culprit_protocol::{
    DecodedProjection as Decoded, DefinitionContentKind, DefinitionReference, EvidenceGapReason,
    query_definitions as native,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

mod versioned;

fn identity() -> NativeQueryIdentity {
    NativeQueryIdentity { query_id: "7".into(), qualifiers: BTreeMap::from([("epoch".into(), "first".into())]) }
}

fn published(
    mut row: ProjectedRow,
    kind: DefinitionContentKind,
    pointer: &'static str,
    payload: &DefinitionPayload,
    retention: PayloadRetention,
) -> Value {
    let field = DefinitionReference { kind, pointer: pointer.into(), payload };
    PreparedPayloads::prepare(&mut Value::Null, std::iter::once(field), retention)
        .unwrap()
        .append_to(&mut row)
        .unwrap();
    serde_json::to_value(row).unwrap()
}

fn inventory(row: &Value) -> PayloadInventory<'_> {
    PayloadInventory::from_row(row.as_object().unwrap(), PayloadRetention::Preview).unwrap()
}

#[test]
fn query_projection_preserves_the_native_identity_and_distinguishes_a_missing_cell_from_an_unknown() {
    let query = native::QueryDefinition {
        id: digest(b"query"),
        origin: StatementOrigin::Application,
        monitoring_template_id: None,
        identity: identity(),
        variant_family: None,
        context: BTreeMap::new(),
        context_available: false,
        source_text_bytes: None,
        sql: DefinitionPayload::from_redacted_text("select 1".into()),
    };
    let mut row = ProjectedRow::default();
    QueryDefinition::project(&query, &mut row).unwrap();
    let mut values = published(
        row,
        DefinitionContentKind::Sql,
        native::QueryDefinition::PAYLOAD_POINTER,
        &query.sql,
        PayloadRetention::Preview,
    );
    let Decoded::Record(decoded) = QueryDefinition::decode(&inventory(&values)).unwrap() else { panic!() };
    assert_eq!(*decoded, query);
    assert_eq!(values["DefinitionPayloads"][0]["pointer"], "/record/data/sql");
    assert!(PlanDefinition::decode(&inventory(&values)).is_err());

    values["NativeIdentity"] = json!({"different":true});
    assert!(matches!(
        QueryDefinition::decode(&inventory(&values)).unwrap(),
        Decoded::Unavailable(EvidenceGapReason::NativeRepresentationRequired)
    ));
    assert_eq!(values.as_object_mut().unwrap().remove("NativeSourceTextBytes"), Some(Value::Null));
    assert!(QueryDefinition::decode(&inventory(&values)).is_err());
}

#[test]
fn restricted_plan_keeps_its_identity_and_a_truncated_plan_stays_in_recovery() {
    let mut plan = native::PlanDefinition {
        id: digest(b"plan"),
        identity: NativePlanIdentity { query: identity(), plan_id: "13".into(), qualifiers: BTreeMap::new() },
        query_definition_id: Some(digest(b"query")),
        engine_version: None,
        native_properties: BTreeMap::new(),
        source_text_bytes: Some("9007199254740993".into()),
        plan: DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted },
    };
    let project = |plan: &native::PlanDefinition| {
        let mut row = ProjectedRow::default();
        PlanDefinition::project(plan, &mut row).unwrap();
        published(
            row,
            DefinitionContentKind::Plan,
            native::PlanDefinition::PAYLOAD_POINTER,
            &plan.plan,
            PayloadRetention::Preview,
        )
    };
    let values = project(&plan);
    assert_eq!(values["DefinitionPayloads"][0]["pointer"], "/record/data/plan");
    let Decoded::Record(decoded) = PlanDefinition::decode(&inventory(&values)).unwrap() else { panic!() };
    assert_eq!(*decoded, plan);

    plan.plan = DefinitionPayload::from_redacted_text("x".repeat(4096));
    let values = project(&plan);
    assert!(matches!(
        PlanDefinition::decode(&inventory(&values)).unwrap(),
        Decoded::Unavailable(EvidenceGapReason::DetailInRecovery)
    ));
}
