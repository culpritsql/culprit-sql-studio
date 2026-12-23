use culprit_model::engine_owners::MAX_OWNER_DEPTH;
use culprit_model::plan::{CodecRegistration, ExportFile, ExportFormat, ExportOptions, MAX_PLAN_DEPTH, PlanKind};
use culprit_model::{EngineRefusal, ErrorCode};

use super::*;
use serde_json::{Value, json};

const POSTGRES: &str = r#"[{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Schema":"public","Startup Cost":0.0,"Total Cost":12.5,"Plan Rows":100,"Plan Width":8}}]"#;
const POSTGRES_REPLY: &str = r###"{"Ok":{"plan_version":1,"engine":"postgres","kind":"estimated","statement":null,"total_cost":12.5,"root":{"id":0,"names":{"relation":{"schema":"public","relation":"orders"}},"op":"Seq Scan","kind":"scan","detail":null,"object":"public.orders","index":null,"seek_predicate":null,"predicate":null,"est_rows":100.0,"est_executions":1.0,"act_rows":null,"act_executions":null,"rows_read":null,"table_rows":null,"subtree_cost":12.5,"self_cost":12.5,"act_time_ms":null,"runtime":null,"warnings":[],"props":{"Plan Width":"8","Startup Cost":"0.0"},"facts":{"expression_cache":false,"conditions":[],"conversions":[],"user_functions":[],"columns_without_statistics":[],"possible_index_names":[],"estimated_row_bytes":8.0},"children":[]},"warnings":[],"index_hints":[],"props":{},"facts":{"trigger_timings":[],"conversions":[],"changed_columns":[]},"raw":"[{\"Plan\":{\"Node Type\":\"Seq Scan\",\"Relation Name\":\"orders\",\"Schema\":\"public\",\"Startup Cost\":0.0,\"Total Cost\":12.5,\"Plan Rows\":100,\"Plan Width\":8}}]","insights":{"items":[],"note":"Without EXPLAIN ANALYZE there are no actual rows, spills or timings to check. PostgreSQL plans never carry index suggestions; Culprit reads filters instead.","scan_context":false},"view":{"kind":"estimated","query":null,"focus_checks":["heavy-query","regression","plan-regression","parameter-sensitive","plan-warnings","memory-grant","missing-index","filtered-scan","scan-heavy","missing-histogram","tuning-advice"],"cost_basis":12.5,"weighed":true,"states_shares":false,"real_work":false,"hottest_cost":null,"hottest_time":null,"timed_total_ms":null,"cost_note":"The plan as a whole is cheap, so no share of its cost is put on one step.","time_note":null,"actual":null,"nodes":[{"id":0,"runs":1.0,"estimated_rows":100.0,"estimated_rows_for_runs":100.0,"rows_out":100.0,"rows_read":null,"misestimate":null,"guess":null,"uncosted":false,"layout_own_share":1.0,"layout_subtree_share":1.0,"cost_share":null,"subtree_cost_share":null,"own_ms":null,"time_share":null,"subtree_time_share":null,"no_share_reason":"The plan as a whole is cheap, so no share of its cost is put on one step.","finding_no_share_reason":"Its estimated cost (12) is too small for a share of it to say where the time goes, but `Seq Scan` reads all of public.orders on every run."}],"insights":[]}}}"###;
const DEADLOCK: &str = include_str!("../tests/data/postgres-deadlock.log");
const SAMPLE_XEL: &[u8] = include_bytes!("../../engines/mssql/portable/src/plan/test_support/mssql-events.sample.xel");
fn response(value: std::result::Result<String, String>) -> Value {
    serde_json::from_str(&value.unwrap()).unwrap()
}
fn registration(tag: &str) -> &'static PlanRegistration<AnyNativePlan, ExtendedEventsBatch> {
    PLAN_REGISTRATIONS.iter().find(|registration| registration.id.as_str() == tag).unwrap()
}

fn subset(tag: &str) -> &'static Registrations {
    std::slice::from_ref(registration(tag))
}

fn plan() -> BuiltinPlan {
    culprit_plans::read_plan_in(POSTGRES, PlanSource::Detect, true, plan_scope(PLAN_REGISTRATIONS), |_, _| {}).unwrap()
}

fn compare_fixture(a: &BuiltinPlan, name_a: &str, b: &BuiltinPlan, name_b: &str) -> culprit_plans::PlanDiff {
    culprit_plans::compare_in((a, name_a), (b, name_b), Default::default(), plan_scope(PLAN_REGISTRATIONS)).unwrap()
}

fn export_fixture(
    plan: &BuiltinPlan,
    title: &str,
    format: ExportFormat,
    options: &ExportOptions,
    clock: &str,
) -> ExportFile {
    culprit_plans::export_plan_in(plan, title, format, options, clock, plan_scope(PLAN_REGISTRATIONS)).unwrap()
}

fn saved_at_depth(depth: usize) -> BuiltinPlan {
    let source = plan();
    let mut portable = source.portable().clone();
    for id in 1..depth {
        let mut parent = source.root.clone();
        parent.id = id as u32;
        parent.children.push(portable.root);
        portable.root = parent;
    }
    BuiltinPlan::new(portable).unwrap()
}

#[test]
fn json_abi_preserves_the_existing_plan_and_rejects_a_conflicting_engine_hint() {
    let expected = serde_json::to_value(plan()).unwrap();
    assert_eq!(serde_json::to_string(&Ok::<_, Error>(plan())).unwrap(), POSTGRES_REPLY);
    assert_eq!(parse_plan(POSTGRES, "null").unwrap(), POSTGRES_REPLY);
    assert_eq!(parse_plan(POSTGRES, "\"postgres\"").unwrap(), POSTGRES_REPLY);
    assert_eq!(response(parse_plan(POSTGRES, "null")), json!({"Ok": expected}));
    let rejected = response(parse_plan(POSTGRES, "\"mysql\""));
    assert_eq!(rejected["Err"]["code"], "invalid_input");
    assert!(rejected.get("Ok").is_none());
    assert_eq!(response(parse_plan("", "null"))["Err"]["code"], "invalid_input");
}

#[test]
fn postgres_plan_uses_one_admitted_policy_at_codec_insights_and_presentation() {
    let postgres = registration("postgres");
    let missing = Box::leak(
        postgres
            .codecs
            .iter()
            .map(|codec| CodecRegistration { codec: None, ..*codec })
            .collect::<Vec<_>>()
            .into_boxed_slice(),
    );
    let unavailable = PlanRegistration {
        id: postgres.id,
        policy: postgres.policy,
        codecs: missing,
        deadlocks: &[],
        events: &[],
        hooks: None,
    };
    for hint in ["null", "\"postgres\""] {
        let mut stages = Vec::new();
        let plan = parse_with_registrations(POSTGRES, hint, subset("postgres"), |step, policy| {
            assert!(std::ptr::eq(policy, postgres.policy));
            stages.push(step);
        })
        .unwrap();
        assert_eq!(stages, [PlanReadStep::Codec, PlanReadStep::Insights, PlanReadStep::Presentation]);
        assert_eq!(encode(Ok(plan)).unwrap(), POSTGRES_REPLY);
        assert!(matches!(
            culprit_plans::read_plan_in(
                POSTGRES,
                if hint == "null" { PlanSource::Detect } else { PlanSource::Hint(postgres.id) },
                true,
                PlanScope { registrations: PLAN_REGISTRATIONS, admission: Some(&ExcludePostgres) },
                |_, _| panic!("excluded engine reached a codec"),
            ),
            Err(PlanReadError::Refused(EngineRefusal::UnknownEngine { tag })) if tag.as_ref() == "postgres"
        ));
        assert!(matches!(
            parse_with_registrations(POSTGRES, hint, std::slice::from_ref(&unavailable), |_, _| panic!("missing codec ran")),
            Err(PlanReadError::Refused(EngineRefusal::ParserNotInstalled { id })) if &id == postgres.id
        ));
    }
    let missing_detector = parse_with_registrations(POSTGRES, "null", subset("sqlite"), |_, _| {
        panic!("an unrecognized format reached a codec")
    })
    .unwrap_err();
    assert!(matches!(missing_detector, PlanReadError::Invalid(error)
        if error.message == t!("engine.plans.unrecognized.json")));
    assert!(matches!(
        parse_with_registrations("[", "\"postgres\"", subset("sqlite"), |_, _| panic!(
            "malformed input reached a codec"
        )),
        Err(PlanReadError::Invalid(_))
    ));
}

#[test]
fn diff_abi_keeps_names_and_unknown_cost_semantics() {
    let a = plan();
    let mut b = a.clone();
    b.edit_portable(|plan| {
        plan.total_cost = 0.0;
        plan.facts.estimated_cost_unavailable = true;
        plan.root.facts_mut().estimated_rows_unavailable = true;
        Ok(())
    })
    .unwrap();
    let expected = compare_fixture(&a, "earlier", &b, "later");
    let actual = response(diff_plans(
        &serde_json::to_string(&a).unwrap(),
        "earlier",
        &serde_json::to_string(&b).unwrap(),
        "later",
    ));
    assert_eq!(actual["Ok"], serde_json::to_value(expected).unwrap());
    assert!(actual["Ok"]["cost_b"].is_null());
    assert!(actual["Ok"]["cost_ratio"].is_null());
    assert_eq!(response(diff_plans("{}", "a", "{}", "b"))["Err"]["code"], "invalid_input");
}

#[test]
fn mixed_portable_facts_keep_the_comparison_and_export_output() {
    let a = yugabyte_plan();
    let b = plan();
    let a_json = serde_json::to_string(&a).unwrap();
    let b_json = serde_json::to_string(&b).unwrap();
    let expected = compare_fixture(&a, "earlier", &b, "later");
    let actual = response(diff_plans(&a_json, "earlier", &b_json, "later"));
    assert_eq!(actual["Ok"], serde_json::to_value(expected).unwrap());
    let clock = "2026-11-22 13:00 UTC";
    let expected = export_fixture(&a, "mixed", ExportFormat::Markdown, &ExportOptions::default(), clock);
    let actual = response(export_plan(&a_json, "mixed", "\"markdown\"", r#"{"redact":true}"#, clock));
    assert_eq!(actual["Ok"], serde_json::to_value(expected).unwrap());
}

#[test]
fn portable_compare_and_export_keep_deep_wire_plans_while_import_stays_bounded() {
    let other = plan();
    let other_json = serde_json::to_string(&other).unwrap();
    let clock = "2026-11-22 13:00 UTC";
    for depth in [56, 57] {
        let branch = r#"{"Node Type":"Result","Total Cost":16,"Plan Rows":100,"Plans":["#.repeat(depth - 1);
        let leaf = r#"{"Node Type":"Seq Scan","Relation Name":"orders","Total Cost":12,"Plan Rows":100}"#;
        let end = "]}".repeat(depth - 1);
        let wire = format!(r#"[{{"Plan":{branch}{leaf}{end}}}]"#);
        // The synthetic parent chain clones leaf costs. Prepare the expected
        // comparison from its facts while passing the untouched wire to the ABI.
        let deep = saved_at_depth(depth);
        assert_eq!(deep.depth(), depth);
        let encoded = serde_json::to_string(&deep).unwrap();
        let compared = response(diff_plans(&encoded, "earlier", &other_json, "later"));
        let deep = culprit_plans::finish_in(deep, plan_scope(PLAN_REGISTRATIONS)).unwrap();
        let expected = compare_fixture(&deep, "earlier", &other, "later");
        assert_eq!(compared["Ok"], serde_json::to_value(expected).unwrap(), "{depth} operators");
        let exported = response(export_plan(&encoded, "deep", "\"markdown\"", r#"{"redact":true}"#, clock));
        let expected = export_fixture(&deep, "deep", ExportFormat::Markdown, &ExportOptions::default(), clock);
        assert_eq!(exported["Ok"], serde_json::to_value(expected).unwrap(), "{depth} operators");

        let imported = response(parse_plan(&wire, "null"));
        if depth == 56 {
            assert!(imported.get("Ok").is_some());
        } else {
            assert_eq!(imported["Err"]["code"], "invalid_input");
            assert!(imported["Err"]["message"].as_str().unwrap().ends_with(&culprit_model::plan::too_deep().message));
        }
    }
}

#[test]
fn deadlock_abi_preserves_observations_with_native_clock_and_error_hint() {
    let expected = culprit_plans::deadlocks::parse_in(DEADLOCK, None, plan_scope(PLAN_REGISTRATIONS)).unwrap();
    let actual = response(parse_deadlock(DEADLOCK));
    assert_eq!(actual["Ok"], serde_json::to_value(expected).unwrap());
    assert_eq!(actual["Ok"].as_array().unwrap().len(), 1);
    assert_eq!(actual["Ok"][0]["at"], "2026-10-11T13:48:28Z");
    assert_eq!(actual["Ok"][0]["source"], "pasted");
    let missing = response(parse_deadlock("no native deadlock here"));
    assert_eq!(missing["Err"]["code"], "invalid_input");
    assert!(missing["Err"]["hint"].is_string());
}

#[test]
fn export_abi_keeps_existing_redaction_html_escaping_and_native_text_refusal() {
    let mut plan = plan();
    plan.edit_portable(|plan| {
        plan.statement = Some("SELECT * FROM orders WHERE token='wasm-private-literal'".into());
        plan.raw = None;
        Ok(())
    })
    .unwrap();
    let encoded = serde_json::to_string(&plan).unwrap();
    for format in ["markdown", "html"] {
        let output = response(export_plan(
            &encoded,
            "portable <script>",
            &serde_json::to_string(format).unwrap(),
            "{\"redact\":true,\"notes\":[]}",
            "2026-11-22 13:00 UTC",
        ));
        let file = &output["Ok"];
        assert_eq!(file["format"], format);
        let contents = file["contents"].as_str().unwrap();
        assert!(!contents.contains("wasm-private-literal"));
        if format == "html" {
            assert!(!contents.contains("<script>"));
        }
    }
    let missing = response(export_plan(
        &encoded,
        "portable",
        "\"native\"",
        "{\"redact\":true,\"notes\":[]}",
        "2026-11-22 13:00 UTC",
    ));
    assert_eq!(missing["Err"]["code"], "invalid_input");
    assert!(missing["Err"]["hint"].is_string());
    assert_eq!(
        response(export_plan(&encoded, "portable", "\"unknown-format\"", "{}", "2026-11-22 13:00 UTC"))["Err"]["code"],
        "invalid_input"
    );
}

#[test]
fn event_limits_accept_the_exact_byte_bound_and_reject_one_over_before_deserialization() {
    let limit = culprit_plans::MAX_PLAN_BYTES;
    let mut at_limit = " ".repeat(limit - 2);
    at_limit.push_str("{}");
    assert_eq!(decode_event_limits(&at_limit).unwrap(), NativeLogLimits::portable_events());
    at_limit.push(' ');
    // Invalid syntax at the first byte still yields the byte-limit error, proving refusal precedes serde.
    at_limit.replace_range(..1, "!");
    let expected = t!("engine.plans.too_large", size = ((limit + 1) / (1024 * 1024)).to_string());
    let limits = decode_event_limits(&at_limit).unwrap_err();
    assert_eq!(limits.code, ErrorCode::InvalidInput);
    assert_eq!(limits.message, expected);
}

#[test]
fn diff_bounds_each_wire_plan_before_parsing_either_owners_facts() {
    let encoded = serde_json::to_string(&plan()).unwrap();
    let limit = culprit_plans::MAX_PLAN_BYTES;
    let mut padded = encoded.clone();
    padded.extend(std::iter::repeat_n(' ', limit - encoded.len()));
    assert_eq!(padded.len(), limit);
    let compare = |a: &str, b: &str| response(diff_plans(a, "before", b, "after"));
    let expected = compare(&encoded, &encoded);
    assert!(expected["Ok"].is_object());
    assert_eq!(compare(&padded, &encoded), expected);
    assert_eq!(compare(&encoded, &padded), expected);

    padded.push(' ');
    padded.replace_range(..1, "!");
    let expected = t!("engine.plans.too_large", size = ((limit + 1) / (1024 * 1024)).to_string());
    for result in [compare(&padded, &encoded), compare(&encoded, &padded)] {
        assert_eq!(result["Err"]["code"], "invalid_input");
        assert_eq!(result["Err"]["message"], expected);
    }
}

#[test]
fn xel_and_extended_events_xml_abis_keep_routes_distinct_redact_literals_and_honor_limits() {
    let xel_out = response(parse_xel(SAMPLE_XEL, "null"));
    let batch = &xel_out["Ok"];
    assert_eq!(batch["format"], "xel");
    assert_eq!(batch["records"].as_array().unwrap().len(), 4);
    assert_eq!(batch["deadlocks"].as_array().unwrap().len(), 1);
    assert_eq!(batch["deadlocks"][0]["position"], 5);
    assert_eq!(batch["deadlocks"][0]["graph"]["processes"].as_array().unwrap().len(), 2);
    for fix in batch["deadlocks"][0]["graph"]["fixes"].as_array().unwrap() {
        assert!(fix["sql"].is_null() || fix["sql"].is_string());
    }
    assert_eq!(batch["locations"][0]["buffer_offset"], 0x5000);
    assert_eq!(batch["records_examined"], 6);

    let raw_json = xel_out.to_string();
    for secret in [
        "private-xel-error-canary",
        "private-xel-msg-canary",
        "private-xel-cancel-canary",
        "private-xel-deadlock-a",
        "private-xel-deadlock-b",
    ] {
        assert!(!raw_json.contains(secret), "WASM XEL output leaked {secret}");
    }

    let capped = response(parse_xel(
        SAMPLE_XEL,
        r#"{"input_bytes":1048576,"record_bytes":65536,"field_bytes":32768,"records":2}"#,
    ));
    assert_eq!(capped["Ok"]["stopped"]["kind"], "record-limit");
    assert_eq!(capped["Ok"]["records"].as_array().unwrap().len(), 1);

    let xml = br#"<events><event name="attention" package="sqlserver" timestamp="2026-11-25T04:24:44.500Z"><data name="duration"><value>2500</value></data><action name="sql_text" package="sqlserver"><value>SELECT 'wasm-xml-secret' AS token</value></action></event></events>"#;
    let xml_out = response(parse_extended_events_xml(xml, "null"));
    assert_eq!(xml_out["Ok"]["format"], "xml");
    assert_eq!(xml_out["Ok"]["records"].as_array().unwrap().len(), 1);
    assert!(!xml_out.to_string().contains("wasm-xml-secret"));

    // Binary .xel and XML routes refuse each other cleanly with hints.
    let xml_on_xel = response(parse_xel(xml, "null"));
    assert_eq!(xml_on_xel["Err"]["code"], "invalid_input");
    assert!(xml_on_xel["Err"]["hint"].as_str().unwrap().contains("parseExtendedEventsXml"));

    let xel_on_xml = response(parse_extended_events_xml(SAMPLE_XEL, "null"));
    assert_eq!(xel_on_xml["Err"]["code"], "invalid_input");
    assert!(xel_on_xml["Err"]["hint"].as_str().unwrap().contains("parseXel"));

    let bad_limits =
        response(parse_xel(SAMPLE_XEL, r#"{"input_bytes":0,"record_bytes":1,"field_bytes":1,"records":1}"#));
    assert_eq!(bad_limits["Err"]["code"], "invalid_input");
}

#[test]
fn parser_error_abi_reports_category_and_position_without_document_text() {
    let xml = "\n<marker-plan value='marker-plan'></wrong>";
    let plan = format!("<ShowPlanXML>{xml}</ShowPlanXML>");
    let deadlock = format!("<deadlock>{xml}</deadlock>");
    for (result, expected) in [
        (
            parse_plan(&plan, "\"mssql\""),
            "This looks like SQL Server showplan XML but Culprit couldn't read it: Could not read the SQL Server plan XML: mismatched XML tags at line 2, column 34",
        ),
        (
            parse_deadlock(&deadlock),
            "This isn't a deadlock graph Culprit can read: mismatched XML tags at line 2, column 34",
        ),
    ] {
        let wire = result.unwrap();
        assert!(!wire.contains("marker-plan"), "{wire}");
        let failure = &serde_json::from_str::<Value>(&wire).unwrap()["Err"];
        assert_eq!(failure["code"], "invalid_input", "{failure}");
        assert_eq!(failure["message"], expected);
    }
}

#[test]
fn browser_diff_and_export_refuse_foreign_type_schema_before_deserialization_can_drop_it() {
    let source = serde_json::to_value(plan()).unwrap();
    let mut foreign = source.clone();
    foreign["native"] = json!({
        "engine": "mssql",
        "facts": { "current_type_schema": { "observed_at": "not-a-clock", "status": "restricted", "types": [] } }
    });
    let wire = foreign.to_string();
    let original = source.to_string();
    for result in [
        response(diff_plans(&wire, "A", &original, "B")),
        response(diff_plans(&original, "A", &wire, "B")),
        response(export_plan(&wire, "Plan", r#""markdown""#, "{}", "2026-10-11T12:00:00Z")),
    ] {
        assert_eq!(result["Err"]["code"], "invalid_input", "{result}");
        assert_eq!(result["Err"]["message"], t!("collection.invalid_source"));
    }
}

#[test]
fn browser_import_preserves_repeated_mariadb_table_members() {
    let input = r#"{"query_block":{
        "table":{"table_name":"orders","access_type":"range","rows":4},
        "block-nl-join":{"table":{"table_name":"items","access_type":"ALL","rows":10},"join_type":"BNL"},
        "table":{"table_name":"shipments","access_type":"ref","rows":1}
    }}"#;
    fn tables(node: &Value, out: &mut Vec<String>) {
        if let Some(object) = node["object"].as_str() {
            out.push(object.to_owned());
        }
        for child in node["children"].as_array().unwrap() {
            tables(child, out);
        }
    }
    let plan = parse_with_registrations(input, "null", subset("mysql"), |_, _| {}).unwrap();
    for root in [serde_json::to_value(&plan.root).unwrap(), response(parse_plan(input, "null"))["Ok"]["root"].clone()] {
        let mut objects = Vec::new();
        tables(&root, &mut objects);
        assert_eq!(objects, ["orders", "items", "shipments"]);
    }
}

#[test]
fn diff_abi_does_not_lend_unowned_statistics_to_either_plan() {
    culprit_model::i18n::scope("en", || {
        let mut actual = plan();
        actual
            .edit_portable(|plan| {
                plan.kind = PlanKind::Actual;
                plan.root.est_rows = 1.0;
                plan.root.act_rows = Some(2_000.0);
                plan.root.act_executions = Some(1.0);
                Ok(())
            })
            .unwrap();
        let fixture = serde_json::to_string(&actual).unwrap();
        let result = response(diff_plans(&fixture, "before", &fixture, "after"));
        assert_eq!(result["Ok"], serde_json::to_value(compare_fixture(&actual, "before", &actual, "after")).unwrap());
        let scenarios = result["Ok"]["scenarios"].as_array().unwrap();
        assert!(scenarios.iter().any(|scenario| scenario["kind"] == "estimates"));

        let mut unbound = serde_json::to_value(&actual).unwrap();
        unbound["statistics"] = json!([{
            "schema": "public", "table": "orders", "name": "orders_idx", "last_updated": null,
            "rows": 1000, "rows_sampled": null, "modifications": 500, "auto_created": false
        }]);
        let unbound = unbound.to_string();
        for (before, after) in [(&unbound, &fixture), (&fixture, &unbound)] {
            let refused = response(diff_plans(before, "before", after, "after"));
            assert_eq!(refused["Err"]["code"], "invalid_input");
        }
    });
}

struct ExcludePostgres;
impl culprit_model::plan::PlanAdmission for ExcludePostgres {
    fn admit(&self, id: &EngineId) -> culprit_model::ResolveResult<()> {
        if id.as_str() == "postgres" {
            return Err(EngineRefusal::UnknownEngine { tag: id.as_str().into() });
        }
        Ok(())
    }
}

#[test]
fn browser_import_keeps_the_56_operator_limit() {
    let at_limit = serde_json::to_string(&saved_at_depth(MAX_PLAN_DEPTH)).unwrap();
    let saved = serde_json::to_string(&saved_at_depth(MAX_PLAN_DEPTH + 1)).unwrap();
    let native = (0..MAX_PLAN_DEPTH).fold(r#"{"Node Type":"Result"}"#.to_owned(), |node, _| {
        format!(r#"{{"Node Type":"Result","Plans":[{node}]}}"#)
    });
    let native = format!(r#"{{"Plan":{native}}}"#);
    for admission in [None, Some(&ExcludePostgres as &dyn culprit_model::plan::PlanAdmission)] {
        let scope = PlanScope { registrations: PLAN_REGISTRATIONS, admission };
        for hint in ["null", r#""postgres""#] {
            for text in [&native, &saved] {
                let expected =
                    parse_with_registrations(text, "null", PLAN_REGISTRATIONS, |_, _| {}).unwrap_err().into_error();
                let hint = decode::<Option<EngineId>>(hint).unwrap();
                let source = hint.as_ref().map_or(PlanSource::Detect, PlanSource::Hint);
                let error =
                    culprit_plans::read_plan_in(text, source, true, scope, |step, _| panic!("entered {step:?}"))
                        .unwrap_err()
                        .into_error();
                assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(expected).unwrap());
            }
        }
    }
    let admitted: BuiltinPlan = serde_json::from_value(response(parse_plan(&at_limit, "null"))["Ok"].clone()).unwrap();
    assert_eq!(admitted.depth(), MAX_PLAN_DEPTH);
}

fn yugabyte_plan() -> BuiltinPlan {
    let samples: Vec<Value> = serde_json::from_str(include_str!("../../../fixtures/plan-samples.json")).unwrap();
    let sample = samples.iter().find(|sample| sample["product"] == "yugabyte").unwrap();
    serde_json::from_value(sample["plans"][0].clone()).unwrap()
}

#[test]
fn browser_rendering_admits_each_plan_and_its_own_companion() {
    let postgres = serde_json::to_string(&plan()).unwrap();
    let yugabyte = serde_json::to_string(&yugabyte_plan()).unwrap();
    let clock = "2026-11-22T12:30:00Z";
    let compare = |registrations| diff_with_registrations(&yugabyte, "Before", &postgres, "After", registrations);
    let export =
        |registrations| export_with_registrations(&yugabyte, "Plan", r#""markdown""#, "{}", clock, registrations);
    assert!(compare(PLAN_REGISTRATIONS).is_ok());
    assert!(export(PLAN_REGISTRATIONS).is_ok());
    let expected: Error = EngineRefusal::UnknownEngine { tag: "yugabyte".into() }.into();
    for error in [compare(subset("postgres")).unwrap_err(), export(subset("postgres")).unwrap_err()] {
        assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(&expected).unwrap());
    }
}

#[test]
fn saved_transport_refuses_plans_without_the_current_version() {
    let good = serde_json::to_value(plan()).unwrap();
    let mut unversioned = good.clone();
    unversioned.as_object_mut().unwrap().remove("plan_version");
    let mut stale = good.clone();
    stale["plan_version"] = json!(0);
    for input in [unversioned.to_string(), stale.to_string()] {
        assert_eq!(response(parse_plan(&input, "null"))["Err"]["code"], "invalid_input");
        let error = WireShape::returned(&input).err().unwrap();
        for reply in [
            response(diff_plans(&input, "A", &good.to_string(), "B")),
            response(export_plan(&input, "Plan", r#""markdown""#, "{}", "2026-10-11T12:00:00Z")),
        ] {
            assert_eq!(reply["Err"], serde_json::to_value(&error).unwrap());
        }
    }
}

#[test]
fn browser_validates_the_whole_request_before_opening_a_plan_owner() {
    let full = PLAN_REGISTRATIONS;
    let excluded = subset("sqlite");
    let mut foreign = serde_json::to_value(plan()).unwrap();
    foreign["native"] = json!({"engine": "mssql", "facts": {"current_type_schema": {"observed_at": "bad-clock"}}});
    let foreign = foreign.to_string();
    let good = serde_json::to_string(&plan()).unwrap();
    let clock = "2026-11-22T12:30:00Z";
    let reply = |error: Error| serde_json::to_value(error).unwrap();
    for registrations in [full, excluded] {
        let syntax = reply(WireShape::returned("{").err().unwrap());
        let bad_format = reply(decode::<ExportFormat>("17").unwrap_err());
        let bad_options = reply(decode::<ExportOptions>("false").unwrap_err());
        for (before, after) in [(foreign.as_str(), "{"), ("{", foreign.as_str())] {
            let malformed = diff_with_registrations(before, "A", after, "B", registrations).unwrap_err();
            assert_eq!(reply(malformed), syntax);
        }
        for (field, invalid) in [
            ("op", serde_json::json!(17)),
            ("children", serde_json::json!({})),
            ("children", serde_json::json!([null])),
        ] {
            let mut malformed = serde_json::to_value(plan()).unwrap();
            malformed["root"][field] = invalid;
            let malformed = malformed.to_string();
            let shape = reply(WireShape::returned(&malformed).err().unwrap());
            for (before, after) in [(&foreign, &malformed), (&malformed, &foreign)] {
                let result = diff_with_registrations(before, "A", after, "B", registrations).unwrap_err();
                assert_eq!(reply(result), shape);
            }
        }
        let format = export_with_registrations(&foreign, "Plan", "17", "{}", clock, registrations).unwrap_err();
        let options =
            export_with_registrations(&foreign, "Plan", r#""html""#, "false", clock, registrations).unwrap_err();
        assert_eq!(reply(format), bad_format);
        assert_eq!(reply(options), bad_options);
        assert!(diff_with_registrations(&foreign, "A", &good, "B", registrations).is_err());
    }
    assert!(diff_with_registrations(&good, "A", &good, "B", full).is_ok());
}

#[test]
fn browser_rejects_an_overdeep_portable_operand_before_either_owner() {
    let full = PLAN_REGISTRATIONS;
    let excluded = subset("sqlite");
    let shallow = serde_json::to_value(plan()).unwrap();
    let leaf = shallow["root"].to_string();
    let excessive = (0..MAX_OWNER_DEPTH)
        .fold(leaf.clone(), |child, _| leaf.replace(r#""children":[]"#, &format!(r#""children":[{child}]"#)));
    let shallow = shallow.to_string();
    let deep = shallow.replacen(&leaf, &excessive, 1);
    assert_ne!(deep, shallow);
    let shape = WireShape::returned(&deep).err().unwrap();
    assert_eq!(shape.code, ErrorCode::InvalidInput);
    assert!(shape.hint.is_none());
    let expected = serde_json::to_value(shape).unwrap();
    for registrations in [full, excluded] {
        for (a, b) in [(&shallow, &deep), (&deep, &shallow)] {
            let error = diff_with_registrations(a, "A", b, "B", registrations).unwrap_err();
            assert_eq!(serde_json::to_value(error).unwrap(), expected);
        }
        let error =
            export_with_registrations(&deep, "Plan", r#""markdown""#, "{}", "2026-11-22T12:30:00Z", registrations)
                .unwrap_err();
        assert_eq!(serde_json::to_value(error).unwrap(), expected);
    }
}

fn six_engine_plan_pairs() -> Vec<(&'static str, BuiltinPlan, BuiltinPlan)> {
    let inputs = [
        (
            "postgres",
            r#"[{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Schema":"public","Startup Cost":0.0,"Total Cost":420.5,"Plan Rows":500,"Plan Width":8,"Filter":"(status = 'open')","Rows Removed by Filter":20000,"Actual Rows":500,"Actual Loops":1,"Actual Total Time":12.5}}]"#,
            r#"[{"Plan":{"Node Type":"Index Scan","Scan Direction":"Forward","Index Name":"orders_status_idx","Relation Name":"orders","Schema":"public","Startup Cost":0.43,"Total Cost":12.4,"Plan Rows":500,"Plan Width":8,"Index Cond":"(status = 'open')","Actual Rows":500,"Actual Loops":1,"Actual Total Time":0.8}}]"#,
        ),
        (
            "yugabyte",
            r#"[{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Schema":"public","Startup Cost":0.0,"Total Cost":420.5,"Plan Rows":500,"Plan Width":123,"Actual Rows":500,"Actual Loops":1,"Actual Total Time":25.0,"Filter":"(created_at = '2026-10-14'::date)","Storage Table Read Requests":8},"Planning Time":11.2,"Execution Time":26.5,"Storage Read Requests":8,"Peak Memory Usage":128}]"#,
            r#"[{"Plan":{"Node Type":"Index Scan","Index Name":"orders_created_idx","Relation Name":"orders","Schema":"public","Startup Cost":48.17,"Total Cost":48.47,"Plan Rows":1,"Plan Width":123,"Actual Rows":1,"Actual Loops":1,"Actual Total Time":2.5,"Index Cond":"(created_at = '2026-10-14'::date)","Storage Table Read Requests":1},"Planning Time":10.9,"Execution Time":3.8,"Storage Read Requests":2,"Peak Memory Usage":89}]"#,
        ),
        (
            "mysql",
            r#"{"query_block":{"select_id":1,"cost_info":{"query_cost":"450.25"},"table":{"table_name":"orders","access_type":"ALL","rows_examined_per_scan":50000,"rows_produced_per_join":50,"filtered":"0.10","cost_info":{"read_cost":"400.00","eval_cost":"50.25","prefix_cost":"450.25","data_read_per_join":"8M"},"attached_condition":"(`shop`.`orders`.`status` = 'open')"}}}"#,
            r#"{"query_block":{"select_id":1,"cost_info":{"query_cost":"15.50"},"table":{"table_name":"orders","access_type":"ref","key":"idx_orders_status","rows_examined_per_scan":50,"rows_produced_per_join":50,"filtered":"100.00","cost_info":{"read_cost":"10.00","eval_cost":"5.50","prefix_cost":"15.50","data_read_per_join":"8K"},"attached_condition":"(`shop`.`orders`.`status` = 'open')"}}}"#,
        ),
        (
            "mssql",
            r#"<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><BatchSequence><Batch><Statements><StmtSimple StatementType="SELECT" StatementText="SELECT id FROM dbo.orders WHERE status = 'open'" StatementSubTreeCost="12.5" StatementEstRows="100"><QueryPlan><RelOp NodeId="0" PhysicalOp="Clustered Index Scan" LogicalOp="Clustered Index Scan" EstimateRows="100" EstimateCPU="0.1" EstimateIO="12.4" AvgRowSize="32" EstimatedTotalSubtreeCost="12.5" TableCardinality="50000"><IndexScan Ordered="false" ScanDirection="FORWARD"><Object Database="[shop]" Schema="[dbo]" Table="[orders]" Index="[PK_orders]"/><Predicate><ScalarOperator ScalarString="[shop].[dbo].[orders].[status]=N'open'"/></Predicate></IndexScan></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#,
            r#"<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><BatchSequence><Batch><Statements><StmtSimple StatementType="SELECT" StatementText="SELECT id FROM dbo.orders WHERE status = 'open'" StatementSubTreeCost="0.05" StatementEstRows="100"><QueryPlan><RelOp NodeId="0" PhysicalOp="Index Seek" LogicalOp="Index Seek" EstimateRows="100" EstimateCPU="0.001" EstimateIO="0.049" AvgRowSize="16" EstimatedTotalSubtreeCost="0.05" TableCardinality="50000"><IndexScan Ordered="true" ScanDirection="FORWARD"><Object Database="[shop]" Schema="[dbo]" Table="[orders]" Index="[IX_orders_status]"/><Predicate><ScalarOperator ScalarString="[shop].[dbo].[orders].[status]=N'open'"/></Predicate></IndexScan></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#,
        ),
        (
            "sqlite",
            "QUERY PLAN\n`--SCAN orders USING AUTOMATIC COVERING INDEX (customer_id=?)",
            "QUERY PLAN\n`--SEARCH orders USING COVERING INDEX idx_orders_customer (customer_id=?)",
        ),
        (
            "clickhouse",
            r#"[{"Plan":{"Node Type":"Sorting","Node Id":"Sorting_6","Description":"Sorting for ORDER BY","Plans":[{"Node Type":"ReadFromMergeTree","Node Id":"ReadFromMergeTree_0","Description":"default.orders","Indexes":[{"Type":"PrimaryKey","Initial Parts":10,"Selected Parts":10,"Initial Granules":100,"Selected Granules":100}]}]}}]"#,
            r#"[{"Plan":{"Node Type":"ReadFromMergeTree","Node Id":"ReadFromMergeTree_0","Description":"default.orders","Indexes":[{"Type":"PrimaryKey","Initial Parts":10,"Selected Parts":2,"Initial Granules":100,"Selected Granules":20}]}}]"#,
        ),
    ];
    inputs
        .into_iter()
        .map(|(engine, raw_before, raw_after)| {
            let id = EngineId::from_static(engine);
            let parse = |raw: &str, label: &str| {
                let parsed = culprit_plans::read_plan_in(
                    raw,
                    PlanSource::Hint(&id),
                    true,
                    plan_scope(PLAN_REGISTRATIONS),
                    |_, _| {},
                )
                .unwrap_or_else(|error| panic!("{engine} {label} fixture failed to parse: {error:?}"));
                assert_eq!(parsed.engine_id().as_str(), engine);
                parsed
            };
            (engine, parse(raw_before, "before"), parse(raw_after, "after"))
        })
        .collect()
}

fn six_engine_plans() -> Vec<(&'static str, BuiltinPlan)> {
    six_engine_plan_pairs().into_iter().map(|(engine, before, _)| (engine, before)).collect()
}

#[test]
fn compare_in_redacts_literals_for_all_six_engines() {
    struct EngineCanaries {
        predicate: &'static str,
        predicate_literals: &'static [&'static str],
        predicate_identifiers: &'static [&'static str],
        seek_predicate: &'static str,
        seek_literals: &'static [&'static str],
        seek_identifiers: &'static [&'static str],
    }

    let cases_for = |engine: &str| -> EngineCanaries {
        match engine {
            "mssql" => EngineCanaries {
                predicate: r#"CONVERT_IMPLICIT(nvarchar(64),[dbo].[orders].[status],0)=N'can''ary-mssql-pred' AND [secret_br_ident_mssql']=987654321 AND [dbo].[orders].[dir]='C:\' AND [dbo].[orders].[tok]=' can-mssql-after-dir' AND "can-dq-mssql"='can-after-dq-mssql'"#,
                predicate_literals: &[
                    "ary-mssql-pred",
                    "can-mssql-after-dir",
                    "987654321",
                    "can-dq-mssql",
                    "can-after-dq-mssql",
                ],
                predicate_identifiers: &["secret_br_ident_mssql"],
                seek_predicate: r#"CONVERT_IMPLICIT(nvarchar(64),[dbo].[orders].[status],0)='can''ary-mssql-seek' AND [secret_seek_ident_mssql]=123456789"#,
                seek_literals: &["ary-mssql-seek", "123456789"],
                seek_identifiers: &["secret_seek_ident_mssql"],
            },
            "postgres" => EngineCanaries {
                predicate: r#"CONVERT_IMPLICIT(varchar(64),"orders"."status",0)='can''ary-pg-pred' AND "orders"."esc"=E'can\'ary-pg-esc' AND "orders"."dq1"=$$can-pg-dollar-empty$$ AND "orders"."dq2"=$tag$can-pg-dollar-tag$tag$ AND "secret_dq_ident_pg'"=987654321 AND "orders"."dir"='C:\' AND "orders"."tok"=' can-pg-after-dir'"#,
                predicate_literals: &[
                    "ary-pg-pred",
                    "ary-pg-esc",
                    "can-pg-dollar-empty",
                    "can-pg-dollar-tag",
                    "can-pg-after-dir",
                    "987654321",
                ],
                predicate_identifiers: &["secret_dq_ident_pg"],
                seek_predicate: r#"CONVERT_IMPLICIT(varchar(64),"orders"."status",0)=$seek$can-pg-seek-dollar$seek$ AND "secret_seek_ident_pg"=123456789"#,
                seek_literals: &["can-pg-seek-dollar", "123456789"],
                seek_identifiers: &["secret_seek_ident_pg"],
            },
            "yugabyte" => EngineCanaries {
                predicate: r#"CONVERT_IMPLICIT(varchar(64),"orders"."status",0)='can''ary-yb-pred' AND "orders"."esc"=E'can\'ary-yb-esc' AND "orders"."dq1"=$$can-yb-dollar-empty$$ AND "orders"."dq2"=$tag$can-yb-dollar-tag$tag$ AND "secret_dq_ident_yb'"=987654321 AND "orders"."dir"='C:\' AND "orders"."tok"=' can-yb-after-dir'"#,
                predicate_literals: &[
                    "ary-yb-pred",
                    "ary-yb-esc",
                    "can-yb-dollar-empty",
                    "can-yb-dollar-tag",
                    "can-yb-after-dir",
                    "987654321",
                ],
                predicate_identifiers: &["secret_dq_ident_yb"],
                seek_predicate: r#"CONVERT_IMPLICIT(varchar(64),"orders"."status",0)=$seek$can-yb-seek-dollar$seek$ AND "secret_seek_ident_yb"=123456789"#,
                seek_literals: &["can-yb-seek-dollar", "123456789"],
                seek_identifiers: &["secret_seek_ident_yb"],
            },
            "mysql" => EngineCanaries {
                predicate: r#"CONVERT_IMPLICIT(varchar(64),`orders`.`status`,0)='can''ary-mysql-pred' AND `secret_bt_ident_mysql'`=987654321 AND `user``_mysql_col`='can-after-bt-mysql' AND `orders`.`bs`='can\' can-mysql-bs' AND `orders`.`dq`="can\"ary-mysql-dq""#,
                predicate_literals: &[
                    "ary-mysql-pred",
                    "can-mysql-bs",
                    "ary-mysql-dq",
                    "987654321",
                    "can-after-bt-mysql",
                ],
                predicate_identifiers: &["secret_bt_ident_mysql"],
                seek_predicate: r#"CONVERT_IMPLICIT(varchar(64),`orders`.`status`,0)='can''ary-mysql-seek' AND `secret_seek_ident_mysql`=123456789 AND `orders`.`esc`='can\'ary-mysql-esc'"#,
                seek_literals: &["ary-mysql-seek", "ary-mysql-esc", "123456789"],
                seek_identifiers: &["secret_seek_ident_mysql"],
            },
            "sqlite" => EngineCanaries {
                predicate: r#"CONVERT_IMPLICIT(varchar(64),[orders].[status],0)='can''ary-sqlite-pred' AND [secret_br_ident_sqlite']=987654321 AND `secret_bt_ident_sqlite`='can-after-bt-sqlite' AND [orders].[dir]='C:\' AND [orders].[tok]=' can-sqlite-after-dir' AND "can-dq-sqlite"='can-after-dq-sqlite'"#,
                predicate_literals: &[
                    "ary-sqlite-pred",
                    "can-sqlite-after-dir",
                    "987654321",
                    "can-after-bt-sqlite",
                    "can-dq-sqlite",
                    "can-after-dq-sqlite",
                ],
                predicate_identifiers: &["secret_br_ident_sqlite", "secret_bt_ident_sqlite"],
                seek_predicate: r#"CONVERT_IMPLICIT(varchar(64),[orders].[status],0)='can''ary-sqlite-seek' AND [secret_seek_ident_sqlite]=123456789"#,
                seek_literals: &["ary-sqlite-seek", "123456789"],
                seek_identifiers: &["secret_seek_ident_sqlite"],
            },
            "clickhouse" => EngineCanaries {
                predicate: "CONVERT_IMPLICIT(varchar(64),`orders`.`status`,0)='can''ary-ch-pred' AND `orders`.`dlr`=$tag$can-ch-dollar$tag$ AND `orders`.`uni`=\u{2018}can-ch-unicode\u{2019} AND `secret_bt_ident_ch'`=987654321 AND `user\\`_ch_col`='can-after-bt-ch' AND \"secret_dq_ident_ch\"='can-after-dq-ch' AND `orders`.`bs`='can\\' can-ch-bs'",
                predicate_literals: &[
                    "ary-ch-pred",
                    "can-ch-bs",
                    "can-ch-dollar",
                    "can-ch-unicode",
                    "987654321",
                    "can-after-bt-ch",
                    "can-after-dq-ch",
                ],
                predicate_identifiers: &["secret_bt_ident_ch", "secret_dq_ident_ch"],
                seek_predicate: r#"CONVERT_IMPLICIT(varchar(64),`orders`.`status`,0)=$seek$can-ch-seek-dollar$seek$ AND `secret_seek_ident_ch`=123456789"#,
                seek_literals: &["can-ch-seek-dollar", "123456789"],
                seek_identifiers: &["secret_seek_ident_ch"],
            },
            other => panic!("unexpected engine fixture {other}"),
        }
    };

    let scope = plan_scope(PLAN_REGISTRATIONS);
    for (engine, base) in six_engine_plans() {
        let case = cases_for(engine);
        let mut before = base.clone();
        before
            .edit_portable(|plan| {
                plan.root.warnings.push(culprit_model::plan::PlanWarning::ImplicitConversion);
                plan.root.predicate = Some(case.predicate.into());
                plan.root.seek_predicate = None;
                if engine == "mssql" {
                    plan.facts.compiled_parameters =
                        Some("@p1 = N'can''ary-param-before', [secret_param_ident_mssql] = 246813579".into());
                }
                Ok(())
            })
            .unwrap();
        let mut after = base.clone();
        if engine == "mssql" {
            after
                .edit_portable(|plan| {
                    plan.facts.compiled_parameters = Some("@p1 = N'can''ary-param-after', @p2 = 135792468".into());
                    Ok(())
                })
                .unwrap();
        }

        let redacted = culprit_plans::redact_plan_in(&before, scope).unwrap();
        assert_predicate_redaction(
            (&before, &after),
            before.root.predicate.as_deref().unwrap(),
            redacted.root.predicate.as_deref().unwrap(),
            case.predicate_literals,
            case.predicate_identifiers,
        );

        let mut seek_after = base.clone();
        seek_after
            .edit_portable(|plan| {
                plan.root.warnings.push(culprit_model::plan::PlanWarning::ImplicitConversion);
                plan.root.predicate = None;
                plan.root.seek_predicate = Some(case.seek_predicate.into());
                Ok(())
            })
            .unwrap();
        let redacted = culprit_plans::redact_plan_in(&seek_after, scope).unwrap();
        assert_predicate_redaction(
            (&base, &seek_after),
            seek_after.root.seek_predicate.as_deref().unwrap(),
            redacted.root.seek_predicate.as_deref().unwrap(),
            case.seek_literals,
            case.seek_identifiers,
        );
    }
}

fn assert_predicate_redaction(
    (before, after): (&BuiltinPlan, &BuiltinPlan),
    original: &str,
    redacted: &str,
    literals: &[&str],
    identifiers: &[&str],
) {
    let engine = before.engine_id().as_str();
    let scope = plan_scope(PLAN_REGISTRATIONS);
    let exported = |options: ExportOptions| {
        let file = culprit_plans::export_diff_in(
            (before, "before"),
            (after, "after"),
            Default::default(),
            ExportFormat::Markdown,
            &options,
            "2026-07-15",
            scope,
        );
        // Markdown escapes the characters of quoted names.
        file.unwrap().contents.replace('\\', "")
    };
    let local = exported(ExportOptions::for_local_reader());
    let shared = exported(ExportOptions::default());
    let diff = compare_fixture(before, "before", after, "after");
    let reply = response(diff_plans(
        &serde_json::to_string(before).unwrap(),
        "before",
        &serde_json::to_string(after).unwrap(),
        "after",
    ));
    assert_eq!(reply["Ok"]["scenarios"], serde_json::to_value(&diff.scenarios).unwrap(), "{engine}");
    let wire = reply["Ok"].to_string();

    // Every owner redacts its own predicate syntax, including expressions it does not interpret.
    for literal in literals {
        assert!(original.contains(literal), "{engine} source predicate missing {literal}");
        assert!(!redacted.contains(literal), "{engine} redacted predicate retained {literal}");
        assert!(!wire.contains(literal), "{engine} comparison retained {literal}");
        assert!(!shared.contains(literal), "{engine} shared comparison retained {literal}");
    }
    for identifier in identifiers {
        assert!(original.contains(identifier), "{engine} source predicate missing {identifier}");
        assert!(redacted.contains(identifier), "{engine} redacted predicate lost {identifier}");
    }

    // Only the SQL Server owner can turn this warning and expression into a conversion scenario.
    let conversion = diff.scenarios.iter().find(|s| s.kind == culprit_plans::ScenarioKind::Conversion);
    let local_conversion = local.lines().find(|line| line.contains("converts a column's type before comparing it"));
    if engine == "mssql" {
        let detail = conversion.and_then(|scenario| scenario.detail.as_deref()).expect("missing conversion detail");
        let local_conversion = local_conversion.expect("missing conversion for a local reader");
        for identifier in identifiers {
            assert!(detail.contains(identifier), "SQL Server conversion lost {identifier}");
            assert!(local_conversion.contains(identifier), "SQL Server unredacted conversion lost {identifier}");
        }
        for literal in literals {
            assert!(local_conversion.contains(literal), "SQL Server unredacted conversion missing {literal}");
        }
    } else {
        assert!(conversion.is_none() && local_conversion.is_none(), "{engine} interpreted a foreign conversion");
    }

    if before.facts().compiled_parameters.is_some() {
        let title = diff
            .scenarios
            .iter()
            .find(|scenario| scenario.kind == culprit_plans::ScenarioKind::Parameters)
            .map(|scenario| scenario.title.as_str())
            .expect("missing SQL Server parameters scenario");
        let local_title = local
            .lines()
            .find(|line| line.contains("Compiled for different parameter values"))
            .expect("missing parameters for a local reader");
        for literal in ["ary-param-before", "246813579", "ary-param-after", "135792468"] {
            assert!(local_title.contains(literal), "unredacted parameters missing {literal}");
            assert!(!wire.contains(literal), "redacted comparison retained parameter literal {literal}");
            assert!(!shared.contains(literal), "shared comparison retained parameter literal {literal}");
        }
        for title in [title, local_title] {
            assert!(title.contains("secret_param_ident_mssql"), "parameters lost quoted identifier");
        }
    }
}

#[test]
fn redact_plan_in_redacts_display_property_literals_for_all_six_engines() {
    let scope = plan_scope(PLAN_REGISTRATIONS);
    for (engine, base) in six_engine_plans() {
        let mut plan = base.clone();
        plan.edit_portable(|portable| {
            portable
                .props
                .insert("PlanCanary".into(), "WHERE token = 'plan-prop-secret-canary' AND id = 987654321".into());
            portable.props.insert("ElapsedMs".into(), "8kB".into());
            portable.props.insert("PlanMeasure".into(), "8kB".into());
            portable
                .root
                .props
                .insert("NodeCanary".into(), "status = 'node-prop-secret-canary' AND amount = 123456789".into());
            portable.root.props.insert("Rows".into(), "4MB".into());
            portable.root.props.insert("NodeMeasure".into(), "4MB".into());
            portable.root.detail = Some("FILTER token = 'node-detail-secret-canary' AND seq = 555666777".into());
            Ok(())
        })
        .unwrap();
        let unredacted_wire = serde_json::to_string(&plan).unwrap();
        for canary in [
            "plan-prop-secret-canary",
            "987654321",
            "node-prop-secret-canary",
            "123456789",
            "node-detail-secret-canary",
            "555666777",
        ] {
            assert!(unredacted_wire.contains(canary), "{engine} unredacted plan missing {canary}");
        }
        let redacted = culprit_plans::redact_plan_in(&plan, scope).unwrap();
        let wire = serde_json::to_string(&redacted).unwrap();
        assert_eq!(redacted.portable().props.get("ElapsedMs").map(String::as_str), Some("…"), "{engine}");
        assert_eq!(redacted.portable().root.props.get("Rows").map(String::as_str), Some("…"), "{engine}");
        assert_eq!(redacted.portable().props.get("PlanMeasure"), None, "{engine}");
        assert_eq!(redacted.portable().root.props.get("NodeMeasure"), None, "{engine}");
        assert!(!redacted.portable().props.contains_key("PlanCanary"), "{engine}");
        assert!(!redacted.portable().root.props.contains_key("NodeCanary"), "{engine}");
        for canary in [
            "plan-prop-secret-canary",
            "987654321",
            "node-prop-secret-canary",
            "123456789",
            "node-detail-secret-canary",
            "555666777",
        ] {
            assert!(!wire.contains(canary), "{engine} redact_plan_in leaked {canary}: {wire}");
        }
    }
}

#[test]
fn column_reference_delimiters_and_alias_suffix_follow_plan_owner_policy() {
    let policy_for = |id: &str| PLAN_REGISTRATIONS.iter().find(|r| r.id.as_str() == id).unwrap().policy;
    let mssql = policy_for("mssql");
    let postgres = policy_for("postgres");
    let mysql = policy_for("mysql");

    // SQL Server accepts brackets, double quotes, `#`, and `as [alias].[column]`, but not backticks.
    assert!(culprit_plans::insights::predicates::is_column_operand_in(
        mssql.dialect(),
        mssql.grammar(),
        "[dbo].[orders].[status] as [o].[status]"
    ));
    assert!(culprit_plans::insights::predicates::is_column_operand_in(
        mssql.dialect(),
        mssql.grammar(),
        "[a]]b].[c.d]"
    ));
    assert!(culprit_plans::insights::predicates::is_column_operand_in(mssql.dialect(), mssql.grammar(), "#tmp.col"));
    assert!(!culprit_plans::insights::predicates::is_column_operand_in(
        mssql.dialect(),
        mssql.grammar(),
        "`orders`.`status`"
    ));

    // PostgreSQL accepts double quotes (with doubling) and bare names, but rejects brackets, backticks, `#`, and `as`.
    assert!(culprit_plans::insights::predicates::is_column_operand_in(
        postgres.dialect(),
        postgres.grammar(),
        "\"a\"\"b\".\"c.d\""
    ));
    for rejected in ["[orders].[status]", "`orders`.`status`", "a#b.col", "\"orders\".\"status\" as \"o\".\"status\""] {
        assert!(
            !culprit_plans::insights::predicates::is_column_operand_in(
                postgres.dialect(),
                postgres.grammar(),
                rejected
            ),
            "postgres should reject {rejected:?}"
        );
    }

    // MySQL accepts backticks (including doubled backticks), rejects brackets, double-quoted identifiers, `#`, and `as`.
    let (_, mysql_plan) = six_engine_plans().into_iter().find(|(engine, _)| *engine == "mysql").unwrap();
    let reference = culprit_plans::insights::predicates::column_reference_in(
        mysql_plan.portable(),
        mysql.dialect(),
        mysql.grammar(),
        "`a``b`.`c.d`",
    )
    .unwrap();
    let table = reference.catalog_relation().expect("the backtick-quoted table is fully visible");
    assert!(table.catalog.is_none());
    assert!(table.schema.is_none());
    assert_eq!(table.relation.as_str(), "a`b");
    assert_eq!(reference.column.as_str(), "c.d");
    assert_eq!(reference.label, "a`b.c.d");
    assert!(culprit_plans::insights::predicates::is_column_operand_in(mysql.dialect(), mysql.grammar(), "`a```"));
    for rejected in ["[orders].[status]", "\"orders\".\"status\"", "a#b.col", "`orders`.`status` as `o`.`status`"] {
        assert!(
            !culprit_plans::insights::predicates::is_column_operand_in(mysql.dialect(), mysql.grammar(), rejected),
            "mysql should reject {rejected:?}"
        );
    }
}

#[test]
fn clearing_display_props_leaves_insights_views_and_comparisons_identical_for_all_six_engines() {
    fn node_has_props(node: &culprit_model::plan::PlanNode) -> bool {
        !node.props.is_empty() || node.children.iter().any(node_has_props)
    }
    fn has_display_props(plan: &culprit_model::plan::PortablePlan) -> bool {
        !plan.props.is_empty() || node_has_props(&plan.root)
    }
    fn clear_node_props(node: &mut culprit_model::plan::PlanNode) {
        node.props.clear();
        for child in &mut node.children {
            clear_node_props(child);
        }
    }
    fn clear_props(plan: &BuiltinPlan) -> BuiltinPlan {
        let mut cleared = plan.clone();
        cleared
            .edit_portable(|portable| {
                portable.props.clear();
                clear_node_props(&mut portable.root);
                Ok(())
            })
            .unwrap();
        assert!(!has_display_props(cleared.portable()));
        cleared
    }
    let scope = plan_scope(PLAN_REGISTRATIONS);
    let empty_context = || culprit_model::plan::PlanViewContext { measurement: None, runs: None, insights: None };
    for (engine, before, after) in six_engine_plan_pairs() {
        assert!(has_display_props(before.portable()), "{engine} parser did not emit display props on before plan");
        assert!(has_display_props(after.portable()), "{engine} parser did not emit display props on after plan");
        let before_cleared = clear_props(&before);
        let after_cleared = clear_props(&after);

        for (label, with_props, without_props) in
            [("before", &before, &before_cleared), ("after", &after, &after_cleared)]
        {
            let insights_with = culprit_plans::insights_in(with_props, &empty_context(), scope).unwrap();
            let insights_without = culprit_plans::insights_in(without_props, &empty_context(), scope).unwrap();
            assert_eq!(
                serde_json::to_value(&insights_with).unwrap(),
                serde_json::to_value(&insights_without).unwrap(),
                "{engine} {label} insights depended on display props"
            );
            let view_with = culprit_plans::view::project_in(with_props, empty_context(), scope).unwrap();
            let view_without = culprit_plans::view::project_in(without_props, empty_context(), scope).unwrap();
            assert_eq!(
                serde_json::to_value(&view_with).unwrap(),
                serde_json::to_value(&view_without).unwrap(),
                "{engine} {label} view depended on display props"
            );
        }

        let diff_with = compare_fixture(&before, "before", &after, "after");
        let diff_without = compare_fixture(&before_cleared, "before", &after_cleared, "after");
        let self_diff = compare_fixture(&before, "before", &before, "after");
        assert_ne!(
            serde_json::to_value(&diff_with).unwrap(),
            serde_json::to_value(&self_diff).unwrap(),
            "{engine} fixture plans must differ meaningfully in compare_in"
        );
        assert_eq!(
            serde_json::to_value(&diff_with).unwrap(),
            serde_json::to_value(&diff_without).unwrap(),
            "{engine} compare_in depended on display props"
        );
    }
}

#[test]
fn dotted_relation_names_use_structured_plan_node_names_without_dot_splitting() {
    let scope = plan_scope(PLAN_REGISTRATIONS);
    let postgres = EngineId::from_static("postgres");
    let schemaless_dotted = r#"[{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders.old","Startup Cost":0.0,"Total Cost":420.5,"Plan Rows":500,"Plan Width":8,"Filter":"(status = 'open')","Rows Removed by Filter":20000,"Actual Rows":500,"Actual Loops":1,"Actual Total Time":12.5}}]"#;
    let schema_qualified = r#"[{"Plan":{"Node Type":"Seq Scan","Schema":"orders","Relation Name":"old","Startup Cost":0.0,"Total Cost":420.5,"Plan Rows":500,"Plan Width":8,"Filter":"(status = 'open')","Rows Removed by Filter":20000,"Actual Rows":500,"Actual Loops":1,"Actual Total Time":12.5}}]"#;
    let dotted =
        culprit_plans::read_plan_in(schemaless_dotted, PlanSource::Hint(&postgres), true, scope, |_, _| {}).unwrap();
    let qualified =
        culprit_plans::read_plan_in(schema_qualified, PlanSource::Hint(&postgres), true, scope, |_, _| {}).unwrap();

    let grammar_for = |id: &str| PLAN_REGISTRATIONS.iter().find(|reg| reg.id.as_str() == id).unwrap().policy.grammar();
    let pg_grammar = grammar_for("postgres");
    let mysql_grammar = grammar_for("mysql");
    let mssql_grammar = grammar_for("mssql");
    assert_eq!(culprit_plans::export::table_for_grammar(&dotted.root, pg_grammar).as_deref(), Some("\"orders.old\""));
    assert_eq!(culprit_plans::export::table_for_grammar(&dotted.root, mysql_grammar).as_deref(), Some("`orders.old`"));
    assert_eq!(culprit_plans::export::table_for_grammar(&dotted.root, mssql_grammar).as_deref(), Some("[orders.old]"));
    assert_eq!(culprit_plans::export::table_for_grammar(&qualified.root, pg_grammar).as_deref(), Some("old"));
    assert_eq!(culprit_plans::export::table_for_grammar(&qualified.root, mysql_grammar).as_deref(), Some("old"));
    assert_eq!(culprit_plans::export::table_for_grammar(&qualified.root, mssql_grammar).as_deref(), Some("old"));

    let context = culprit_model::plan::PlanViewContext { measurement: None, runs: None, insights: None };
    let dotted_insights = culprit_plans::insights_in(&dotted, &context, scope).unwrap();
    let qualified_insights = culprit_plans::insights_in(&qualified, &context, scope).unwrap();
    let dotted_scan = dotted_insights.items.iter().find(|item| item.rule.as_str() == "scan-filter").unwrap();
    let qualified_scan = qualified_insights.items.iter().find(|item| item.rule.as_str() == "scan-filter").unwrap();
    assert!(dotted_scan.verify.contains("orders.old"), "{}", dotted_scan.verify);
    assert!(dotted_scan.fix_sql.is_none(), "schemaless table must not invent a schema: {:?}", dotted_scan.fix_sql);
    assert!(
        qualified_scan
            .fix_sql
            .as_ref()
            .unwrap()
            .render(
                culprit_model::AdviceDisclosure::Granted,
                PLAN_REGISTRATIONS.iter().find(|reg| reg.id.as_str() == "postgres").unwrap().policy.dialect(),
                pg_grammar
            )
            .unwrap()
            .contains("orders.old"),
        "{:?}",
        qualified_scan.fix_sql
    );
}

#[test]
fn event_log_abi_merges_partial_limits_from_model_defaults_and_refuses_unknown_or_invalid_fields() {
    let defaults = NativeLogLimits::portable_events();
    assert_eq!(decode_event_limits("null").unwrap(), defaults);
    assert_eq!(decode_event_limits("{}").unwrap(), defaults);
    assert_eq!(decode_event_limits(r#"{"records":null}"#).unwrap(), defaults);
    assert_eq!(decode_event_limits(r#"{"records":2}"#).unwrap(), NativeLogLimits { records: 2, ..defaults });
    assert_eq!(decode_event_limits(r#"{"unknown":1}"#).unwrap_err().code, ErrorCode::InvalidInput);

    let full = response(parse_xel(SAMPLE_XEL, "{}"));
    assert_eq!(full["Ok"]["records"].as_array().unwrap().len(), 4);

    let null_records_xel = response(parse_xel(SAMPLE_XEL, r#"{"records":null}"#));
    assert_eq!(null_records_xel["Ok"]["records"].as_array().unwrap().len(), 4);

    let capped = response(parse_xel(SAMPLE_XEL, r#"{"records":2}"#));
    assert_eq!(capped["Ok"]["stopped"]["kind"], "record-limit");
    assert_eq!(capped["Ok"]["records"].as_array().unwrap().len(), 1);

    let bad_partial = response(parse_xel(SAMPLE_XEL, r#"{"input_bytes":0}"#));
    assert_eq!(bad_partial["Err"]["code"], "invalid_input");

    let unknown_field = response(parse_xel(SAMPLE_XEL, r#"{"unknown":1}"#));
    assert_eq!(unknown_field["Err"]["code"], "invalid_input");

    let xml = br#"<events><event name="attention" package="sqlserver" timestamp="2026-11-25T04:24:44.500Z"><data name="duration"><value>2500</value></data></event><event name="attention" package="sqlserver" timestamp="2026-11-25T04:24:45.500Z"><data name="duration"><value>2500</value></data></event></events>"#;
    let xml_capped = response(parse_extended_events_xml(xml, r#"{"records":1}"#));
    assert_eq!(xml_capped["Ok"]["stopped"]["kind"], "record-limit");
    assert_eq!(xml_capped["Ok"]["records"].as_array().unwrap().len(), 1);

    let null_records_xml = response(parse_extended_events_xml(xml, r#"{"records":null}"#));
    assert_eq!(null_records_xml["Ok"]["records"].as_array().unwrap().len(), 2);

    for over_limit in [r#"{"records":4097}"#, r#"{"input_bytes":8388609}"#] {
        let xel_refused = response(parse_xel(SAMPLE_XEL, over_limit));
        assert_eq!(xel_refused["Err"]["code"], "invalid_input", "parse_xel {over_limit}");
        let xml_refused = response(parse_extended_events_xml(xml, over_limit));
        assert_eq!(xml_refused["Err"]["code"], "invalid_input", "parse_extended_events_xml {over_limit}");
    }
}

#[test]
fn precomputed_plan_shares_match_per_node_share_and_reason_queries() {
    let scope = plan_scope(PLAN_REGISTRATIONS);
    let postgres = EngineId::from_static("postgres");
    let mysql = EngineId::from_static("mysql");
    let guessed_pg = r#"[{"Plan":{"Node Type":"Nested Loop","Startup Cost":0.0,"Total Cost":500.0,"Plan Rows":10,"Plan Width":8,"Plans":[{"Node Type":"Seq Scan","Relation Name":"orders","Schema":"public","Startup Cost":0.0,"Total Cost":200.0,"Plan Rows":10,"Plan Width":8,"Filter":"(status = ANY ($1))"},{"Node Type":"Index Scan","Relation Name":"items","Schema":"public","Index Name":"items_order_id_idx","Startup Cost":0.0,"Total Cost":30.0,"Plan Rows":1,"Plan Width":8,"Index Cond":"(order_id = orders.id)"}]}}]"#;
    let uncosted_mysql = r#"{"query_block":{"select_id":1,"cost_info":{"query_cost":"500.00"},"ordering_operation":{"using_filesort":true,"table":{"table_name":"orders","access_type":"ALL","rows_examined_per_scan":5000,"cost_info":{"read_cost":"400.00","eval_cost":"100.00","prefix_cost":"500.00"}}}}}"#;

    let mut cases = six_engine_plans();
    cases.push((
        "postgres-guessed",
        culprit_plans::read_plan_in(guessed_pg, PlanSource::Hint(&postgres), true, scope, |_, _| {}).unwrap(),
    ));
    cases.push((
        "mysql-uncosted",
        culprit_plans::read_plan_in(uncosted_mysql, PlanSource::Hint(&mysql), true, scope, |_, _| {}).unwrap(),
    ));
    let misestimated_runs = culprit_plans::insights::PlanRunContext {
        reads_per_execution: None,
        rows_handled_per_execution: Some(50_000.0),
        writes_rows: false,
        read_unit: culprit_model::ReadUnit::Pages,
        times: None,
    };

    for (label, wire) in cases {
        let input = scope.open(&wire).unwrap();
        for runs in [None, Some(&misestimated_runs)] {
            let view = culprit_plans::view::project_in(
                &wire,
                culprit_model::plan::PlanViewContext { measurement: None, runs, insights: None },
                scope,
            )
            .unwrap();
            assert_eq!(view.cost_note, culprit_plans::export::shares_note_in(input, runs), "{label}");
            for node in input.wire().nodes() {
                let op = view.nodes.iter().find(|entry| entry.id == node.id).unwrap();
                assert_eq!(op.cost_share, culprit_plans::export::share_in(input, node), "{label} node {}", node.id);
                assert_eq!(
                    op.no_share_reason,
                    culprit_plans::export::no_share_reason_in(input, node, runs),
                    "{label} node {}",
                    node.id
                );
                assert_eq!(
                    op.finding_no_share_reason,
                    culprit_plans::export::finding_no_share_reason_in(input, node, runs),
                    "{label} node {}",
                    node.id
                );
            }
        }
        let html = culprit_plans::export_plan_in(
            &wire,
            "Plan",
            ExportFormat::Html,
            &ExportOptions::default(),
            "2026-12-01 00:00 UTC",
            scope,
        )
        .unwrap();
        let md = culprit_plans::export_plan_in(
            &wire,
            "Plan",
            ExportFormat::Markdown,
            &ExportOptions::default(),
            "2026-12-01 00:00 UTC",
            scope,
        )
        .unwrap();
        assert!(!html.contents.is_empty() && !md.contents.is_empty(), "{label}");
    }
}

#[test]
fn presented_plan_round_trips_through_diff_and_export_without_trusting_advice_text() {
    let raw = r#"[{"Plan":{"Node Type":"Seq Scan","Schema":"public","Relation Name":"orders","Startup Cost":0.0,"Total Cost":420.5,"Plan Rows":500,"Plan Width":8,"Filter":"(status = 'open')","Rows Removed by Filter":20000,"Actual Rows":500,"Actual Loops":1,"Actual Total Time":12.5}}]"#;
    let parsed = response(parse_plan(raw, r#""postgres""#));
    let mut plan_value = parsed["Ok"].clone();
    let presented_json = serde_json::to_string(&plan_value).unwrap();
    {
        let items = plan_value["insights"]["items"].as_array().expect("presented plan has insights");
        let scan = items.iter().find(|item| item["rule"] == "scan-filter").expect("scan-filter insight");
        assert!(
            scan["fix_sql"].is_string(),
            "parsePlanJson must present fix_sql as a rendered string, got {}",
            scan["fix_sql"]
        );
    }
    assert!(
        serde_json::from_str::<BuiltinPlan>(&presented_json).is_err(),
        "saved wire BuiltinPlan must refuse bare-string fix_sql from presented JSON"
    );

    // Tamper caller-supplied advice text; diffPlansJson and exportPlanJson must ignore it and re-derive insights.
    let items = plan_value["insights"]["items"].as_array_mut().expect("presented plan has insights");
    let scan = items.iter_mut().find(|item| item["rule"] == "scan-filter").expect("scan-filter insight");
    scan["fix_sql"] = serde_json::Value::String("TAMPERED_ADVICE_CANARY".into());
    plan_value["view"] = json!({"forged": "TAMPERED_VIEW_CANARY"});
    let tampered_json = serde_json::to_string(&plan_value).unwrap();

    let diff = response(diff_plans(&tampered_json, "before", &tampered_json, "after"));
    assert!(diff.get("Ok").is_some(), "diffPlansJson must accept presented plan input: {diff}");
    assert!(!diff.to_string().contains("TAMPERED_ADVICE_CANARY"));

    let exported = response(export_plan(
        &tampered_json,
        "Plan",
        r#""markdown""#,
        r#"{"redact":true,"notes":[]}"#,
        "2026-12-01 00:00 UTC",
    ));
    assert!(exported.get("Ok").is_some(), "exportPlanJson must accept presented plan input: {exported}");
    assert!(!exported.to_string().contains("TAMPERED_ADVICE_CANARY"));
    assert!(!exported.to_string().contains("TAMPERED_VIEW_CANARY"));
    let trusted = parse_with_registrations(raw, r#""postgres""#, PLAN_REGISTRATIONS, |_, _| {}).unwrap();
    let expected =
        export_fixture(&trusted, "Plan", ExportFormat::Markdown, &ExportOptions::default(), "2026-12-01 00:00 UTC");
    assert_eq!(exported["Ok"], serde_json::to_value(expected).unwrap());
}
