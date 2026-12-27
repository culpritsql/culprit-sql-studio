use super::*;
use crate::analytical::payloads::expanded_bytes;
use crate::analytical::projection::ScalarType;
use culprit_protocol::{CollectionBudget, TelemetryStream};

#[test]
fn opt_in_changes_only_standalone_query_and_plan_payloads() {
    use culprit_protocol::QueryHistoryDescription;

    let history: QueryHistoryDescription = serde_json::from_value(json!({
        "interval": { "native_id": "period-4", "from": "2026-01-08T03:04:05Z", "until": "2026-01-08T04:04:05Z" },
        "recording": { "kind": "throughout" },
        "query_ids": { "kind": "in-target" },
        "population_binding": { "kind": "unknown" },
        "waits": null,
        "dimensions": {},
        "native_properties": { (QueryHistoryDescription::DEFINITION_MODE): QueryHistoryDescription::VERSIONED_DEFINITIONS }
    })).unwrap();
    for stream in TelemetryStream::ALL {
        assert_eq!(PayloadRetention::for_stream(stream, None), PayloadRetention::Preview);
        let expected = match stream {
            TelemetryStream::QueryDefinitions => PayloadRetention::VersionedQuery,
            TelemetryStream::PlanDefinitions => PayloadRetention::VersionedPlan,
            _ => PayloadRetention::Preview,
        };
        assert_eq!(PayloadRetention::for_stream(stream, Some(&history)), expected);
    }
}

#[test]
fn invalid_redaction_receipts_never_reach_the_compressor() {
    let mut payload = DefinitionPayload::from_redacted_text("計画".repeat(1024));
    let DefinitionPayload::Available { text, .. } = &mut payload else { panic!() };
    text.push('x');
    let field = DefinitionReference {
        kind: DefinitionContentKind::Plan,
        pointer: native::PlanDefinition::PAYLOAD_POINTER.into(),
        payload: &payload,
    };
    assert!(
        PreparedPayloads::prepare(&mut Value::Null, std::iter::once(field), PayloadRetention::VersionedPlan).is_err()
    );
}

fn plan_definition(plan: DefinitionPayload) -> native::PlanDefinition {
    native::PlanDefinition {
        id: digest(b"plan"),
        identity: NativePlanIdentity { query: identity(), plan_id: "13".into(), qualifiers: BTreeMap::new() },
        query_definition_id: Some(digest(b"query")),
        engine_version: None,
        native_properties: BTreeMap::new(),
        source_text_bytes: None,
        plan,
    }
}

fn projected(plan: &native::PlanDefinition) -> Value {
    let mut row = ProjectedRow::default();
    PlanDefinition::project(plan, &mut row).unwrap();
    published(
        row,
        DefinitionContentKind::Plan,
        native::PlanDefinition::PAYLOAD_POINTER,
        &plan.plan,
        PayloadRetention::VersionedPlan,
    )
}

fn decode(values: &Value) -> culprit_model::Result<Decoded<native::PlanDefinition>> {
    let payloads = PayloadInventory::from_row(values.as_object().unwrap(), PayloadRetention::VersionedPlan)?;
    PlanDefinition::decode(&payloads)
}

fn large_xml() -> String {
    const SIZE: usize = 2 * 1024 * 1024;
    const END: &str = "</Concat></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>";
    let mut xml = String::from(
        r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementType="SELECT"><QueryPlan><RelOp NodeId="0" PhysicalOp="Concatenation"><Concat>"#,
    );
    for id in 1.. {
        let rows = id * 7919 % 100003;
        let scan = format!(
            r#"<RelOp NodeId="{id}" PhysicalOp="Table Scan" LogicalOp="Table Scan" EstimateRows="{rows}"><OutputList><ColumnReference Table="[orders]" Column="[c{id}]" /></OutputList><TableScan><Object Schema="[dbo]" Table="[orders]" /></TableScan></RelOp>"#
        );
        if xml.len() + scan.len() + END.len() > SIZE {
            break;
        }
        xml.push_str(&scan);
    }
    xml.push_str(&" ".repeat(SIZE - xml.len() - END.len()));
    xml.push_str(END);
    xml
}

#[test]
fn two_mib_plan_round_trips_in_one_bounded_column_with_deterministic_ordered_chunks() {
    let xml = large_xml();
    let expected_bytes = xml.len() as u64;
    let plan = plan_definition(DefinitionPayload::from_redacted_text(xml));
    let values = projected(&plan);
    assert_eq!(values, projected(&plan));
    let inventory = &values["DefinitionPayloads"];
    let column = ScalarType::JsonContainer.source(inventory, false).unwrap();
    assert_eq!(ScalarType::JsonContainer.returned(&json!(column.to_string()), false).unwrap(), column);
    assert_eq!(inventory[0]["preview"].as_str().unwrap().len(), 1024);
    assert_eq!(inventory[0]["preview_truncated"], true);
    assert_eq!(inventory[0]["body"]["encoding"], "gzip-base64-v1");
    let chunks = inventory[0]["body"]["chunks"].as_array().unwrap();
    assert!(chunks.len() > 1);
    assert_eq!(inventory[0]["body"]["chunk_count"], chunks.len());
    assert_eq!(expanded_bytes(TelemetryStream::PlanDefinitions, values.as_object().unwrap()).unwrap(), expected_bytes);
    assert!(PayloadInventory::from_row(values.as_object().unwrap(), PayloadRetention::Preview).is_err());
    let Decoded::Record(decoded) = decode(&values).unwrap() else { panic!("complete plan") };
    assert_eq!(*decoded, plan);

    let mut shuffled = values;
    shuffled["DefinitionPayloads"][0]["body"]["chunks"].as_array_mut().unwrap().swap(0, 1);
    assert!(decode(&shuffled).is_err());
}

#[test]
fn versioned_references_reject_corruption_without_recovery_or_a_partial_body() {
    let plan = plan_definition(DefinitionPayload::from_redacted_text("計画".repeat(1024)));
    let values = projected(&plan);
    let Decoded::Record(decoded) = decode(&values).unwrap() else { panic!() };
    assert_eq!(*decoded, plan);
    for (field, replacement) in [
        ("/DefinitionPayloads/0/bytes", json!(1025)),
        ("/DefinitionPayloads/0/preview", json!("bad prefix")),
        ("/DefinitionPayloads/0/preview_truncated", json!(false)),
        ("/DefinitionPayloads/0/sha256", json!(digest(b"wrong"))),
        ("/DefinitionPayloads/0/redaction_version", json!(0)),
        ("/DefinitionPayloads/0/body/encoding", json!("unsupported")),
        ("/DefinitionPayloads/0/body/chunk_count", json!(2)),
        ("/DefinitionPayloads/0/body/chunks", json!([])),
        ("/DefinitionPayloads/0/body/compressed_bytes", json!(3)),
        ("/PlanPayloadSha256", json!(digest(b"wrong"))),
        ("/PlanRedactionVersion", json!(0)),
    ] {
        let mut changed = values.clone();
        *changed.pointer_mut(field).unwrap() = replacement;
        assert!(decode(&changed).is_err(), "{field}");
    }
    let mut missing = values;
    missing["DefinitionPayloads"][0].as_object_mut().unwrap().remove("body");
    assert!(decode(&missing).is_err());
}

#[test]
fn expansion_and_storage_ceilings_leave_explicit_recovery_gaps_and_no_partial_chunks() {
    let noisy = (0..8192u32).map(|index| digest(&index.to_be_bytes())).collect::<String>();
    let oversized = "x".repeat(CollectionBudget::upper_limits().max_plan_bytes as usize + 1);
    for text in [noisy, oversized] {
        let plan = plan_definition(DefinitionPayload::from_redacted_text(text));
        let values = projected(&plan);
        assert_eq!(values["DefinitionPayloads"][0]["body"], json!({"encoding":"recovery-only-oversized"}));
        assert_eq!(expanded_bytes(TelemetryStream::PlanDefinitions, values.as_object().unwrap()).unwrap(), 0);
        assert!(matches!(decode(&values).unwrap(), Decoded::Unavailable(EvidenceGapReason::DetailInRecovery)));
    }
}

#[test]
fn withheld_or_short_definitions_keep_their_typed_state_without_compression() {
    for payload in [
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted },
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing },
        DefinitionPayload::from_redacted_text("é".repeat(512)),
    ] {
        let plan = plan_definition(payload);
        let values = projected(&plan);
        assert!(values["DefinitionPayloads"][0].get("body").is_none());
        let Decoded::Record(decoded) = decode(&values).unwrap() else { panic!() };
        assert_eq!(*decoded, plan);
    }
}
