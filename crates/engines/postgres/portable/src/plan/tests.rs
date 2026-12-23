use super::*;

fn probe(input: &str) -> Probe<'_> {
    Probe::new(input, input, input, input.trim_start(), true).unwrap()
}

#[test]
fn the_registrations_identify_formats_with_or_without_the_decoders() {
    let json = probe(r#"[{"Plan":{"Node Type":"Seq Scan"}}]"#);
    assert!(matches!((CODEC_POSTGRES_JSON.detect)(&json), Ok(Claim::Shared("postgres-explain-json"))));
    (CODEC_POSTGRES_JSON.preflight)(&json).unwrap();
    let text = probe("Index Scan using ix on public.orders  (cost=1..2 rows=1 width=4)");
    assert!(matches!((CODEC_POSTGRES_TEXT.detect)(&text), Ok(Claim::Match)));
    (CODEC_POSTGRES_TEXT.preflight)(&text).unwrap();
    assert_eq!(CODEC_POSTGRES_JSON.codec.is_some(), cfg!(feature = "plan-codecs"));
    assert_eq!(CODEC_POSTGRES_TEXT.codec.is_some(), cfg!(feature = "plan-codecs"));
    assert_eq!(DEADLOCK_POSTGRES_LOG.codec.is_some(), cfg!(feature = "plan-codecs"));
    assert!(matches!((DEADLOCK_POSTGRES_LOG.detect)("ERROR: deadlock detected"), Claim::Match));
}

#[test]
fn explicit_storage_markers_leave_the_shared_postgres_claim() {
    let json = probe(r#"{"Plan":{"Node Type":"Seq Scan","Storage Filter":"region = 1"}}"#);
    assert!(matches!((CODEC_POSTGRES_JSON.detect)(&json), Ok(Claim::NoMatch)));
}

#[cfg(feature = "plan-codecs")]
#[test]
fn text_codec_preserves_components_and_native_join_semantics() {
    use culprit_model::plan::PlanJoinKind;
    let input = r#"Nested Loop Anti Join  (cost=0..2 rows=1 width=4)
    ->  Index Scan using "ix on ""ship""" on "sales.on hold"."orders.using part" "o on hold"  (cost=0.1..1 rows=1 width=4)"#;
    let parsed = CODEC_POSTGRES_TEXT.codec.unwrap().parse(&probe(input), &crate::PLAN_POLICY).unwrap();
    let names = &parsed.plan.root.children[0].names;
    let relation = names.relation.as_ref().unwrap();
    assert_eq!(parsed.plan.root.facts.join_kind, Some(PlanJoinKind::Anti));
    assert_eq!(relation.schema.as_ref().unwrap().as_str(), "sales.on hold");
    assert_eq!(relation.relation.as_str(), "orders.using part");
    assert_eq!(names.index.as_ref().unwrap().as_str(), r#"ix on "ship""#);
    assert_eq!(names.alias.as_ref().unwrap().as_str(), "o on hold");
    assert!(parsed.native.is_none());
}

#[cfg(feature = "plan-codecs")]
#[test]
fn json_codec_uses_the_probe_tree_and_preserves_a_measured_zero() {
    use culprit_model::plan::{PlanBitmapOperation, PlanKind};
    let input = r#"{"Query Text":"SELECT * FROM orders","Plan":{"Node Type":"BitmapAnd","Plans":[
        {"Node Type":"Index Only Scan","Relation Name":"orders.today","Heap Fetches":0,"Actual Loops":1}
    ]}}"#;
    let parsed = CODEC_POSTGRES_JSON.codec.unwrap().parse(&probe(input), &crate::PLAN_POLICY).unwrap();
    assert_eq!(parsed.plan.engine, crate::ID);
    assert_eq!(parsed.plan.kind, PlanKind::Actual);
    assert_eq!(parsed.plan.statement.as_deref(), Some("SELECT * FROM orders"));
    assert_eq!(parsed.plan.root.facts.bitmap_operation, Some(PlanBitmapOperation::And));
    let scan = &parsed.plan.root.children[0];
    assert_eq!(scan.facts.heap_fetches, Some(0.0));
    let relation = scan.names.relation.as_ref().unwrap();
    assert!(relation.schema.is_none());
    assert_eq!(relation.relation.as_str(), "orders.today");
    assert!(parsed.native.is_none());
}

#[cfg(feature = "plan-codecs")]
#[test]
fn raw_redaction_keeps_native_shape_and_masks_quoted_sql_literals() {
    let codec = CODEC_POSTGRES_JSON.codec.unwrap();
    let input = r#"{"Plan":{"Node Type":"Seq Scan","Plan Rows":0,"Filter":"note = $token$private$token$"}}"#;
    let redacted = codec.redact_raw(input, &crate::PLAN_POLICY).unwrap().unwrap();
    assert!(!redacted.contains("private"));
    let parsed = codec.parse(&probe(&redacted), &crate::PLAN_POLICY).unwrap();
    assert_eq!(parsed.plan.root.est_rows, 0.0);
    assert_eq!(parsed.plan.root.op, "Seq Scan");
}

#[cfg(feature = "plan-codecs")]
#[test]
fn the_probe_exposes_the_unwrapped_tree_and_query_text() {
    let inner = r#"[{"Query Text":"SELECT * FROM orders","Plan":{"Node Type":"Seq Scan"}}]"#;
    let input = serde_json::json!([{"QUERY PLAN":inner}]).to_string();
    let probe = probe(&input);
    assert!(matches!((CODEC_POSTGRES_JSON.detect)(&probe), Ok(Claim::Shared("postgres-explain-json"))));
    let parsed = CODEC_POSTGRES_JSON.codec.unwrap().parse(&probe, &crate::PLAN_POLICY).unwrap();
    assert_eq!(parsed.plan.statement.as_deref(), Some("SELECT * FROM orders"));
}

#[cfg(feature = "plan-codecs")]
#[test]
fn function_scan_text_decoder_keeps_schema_and_function_name_separate() {
    let quoted = r#"Function Scan on "my.schema"."my.func" f  (cost=0.00..1.00 rows=1 width=4)"#;
    let tree = text::to_json(quoted).unwrap();
    let plan = tree.get(0).and_then(|t| t.get("Plan")).and_then(serde_json::Value::as_object).unwrap();
    assert_eq!(plan.get("Schema").and_then(serde_json::Value::as_str), Some("my.schema"));
    assert_eq!(plan.get("Function Name").and_then(serde_json::Value::as_str), Some("my.func"));
    assert_eq!(plan.get("Alias").and_then(serde_json::Value::as_str), Some("f"));

    let parsed = CODEC_POSTGRES_TEXT.codec.unwrap().parse(&probe(quoted), &crate::PLAN_POLICY).unwrap();
    assert_eq!(parsed.plan.root.props.get("Function Name").map(String::as_str), Some("my.func"));

    let plain = "Table Function Scan on public.my_func  (cost=0.00..1.00 rows=1 width=4)";
    let plain_tree = text::to_json(plain).unwrap();
    let plain_plan = plain_tree.get(0).and_then(|t| t.get("Plan")).and_then(serde_json::Value::as_object).unwrap();
    assert_eq!(plain_plan.get("Schema").and_then(serde_json::Value::as_str), Some("public"));
    assert_eq!(plain_plan.get("Function Name").and_then(serde_json::Value::as_str), Some("my_func"));
}

#[cfg(feature = "plan-codecs")]
#[test]
fn a_plan_value_is_checked_for_nesting_before_its_properties_are_read() {
    use culprit_model::plan::PlanKind;
    use serde_json::{Value, json};
    // A small stack, so a reader that recursed first would overflow instead of refusing.
    let reader = || {
        let mut plan = json!({"Plan": {"Node Type": "Result", "Total Cost": 1}});
        let read = |plan: &Value| from_value(plan, PlanKind::Estimated, None, None).map(|parsed| parsed.plan);
        // The plan's own envelope counts toward the reader's nesting limit.
        plan["extra"] = (0..126).fold(Value::Null, |value, _| Value::Array(vec![value]));
        assert!(read(&plan).is_ok(), "127 containers fit the text reader's nesting limit");
        let nested = plan["extra"].take();
        plan["extra"] = Value::Array(vec![nested]);
        let error = read(&plan).expect_err("a programmatic plan with 128 containers was accepted");
        assert_eq!(error.message, culprit_model::t!("plans.parse.data"));
    };
    std::thread::Builder::new().stack_size(512 * 1024).spawn(reader).unwrap().join().unwrap();
}
