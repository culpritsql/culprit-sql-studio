use culprit_core::engines::ids;

use super::*;
use serde_json::{Value, json};

const POSTGRES: &str = r#"[{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Schema":"public","Startup Cost":0.0,"Total Cost":12.5,"Plan Rows":100,"Plan Width":8}}]"#;
const POSTGRES_REPLY: &str = r###"{"Ok":{"plan_version":1,"engine":"postgres","kind":"estimated","statement":null,"total_cost":12.5,"root":{"id":0,"names":{"relation":{"schema":"public","relation":"orders"}},"op":"Seq Scan","kind":"scan","detail":null,"object":"public.orders","index":null,"seek_predicate":null,"predicate":null,"est_rows":100.0,"est_executions":1.0,"act_rows":null,"act_executions":null,"rows_read":null,"table_rows":null,"subtree_cost":12.5,"self_cost":12.5,"act_time_ms":null,"runtime":null,"warnings":[],"props":{"Plan Width":"8","Startup Cost":"0.0"},"facts":{"expression_cache":false,"conditions":[],"conversions":[],"user_functions":[],"columns_without_statistics":[],"possible_index_names":[],"estimated_row_bytes":8.0},"children":[]},"warnings":[],"index_hints":[],"props":{},"facts":{"trigger_timings":[],"conversions":[],"changed_columns":[]},"raw":"[{\"Plan\":{\"Node Type\":\"Seq Scan\",\"Relation Name\":\"orders\",\"Schema\":\"public\",\"Startup Cost\":0.0,\"Total Cost\":12.5,\"Plan Rows\":100,\"Plan Width\":8}}]","insights":{"items":[],"note":"Without EXPLAIN ANALYZE there are no actual rows, spills or timings to check. PostgreSQL plans never carry index suggestions; Culprit reads filters instead.","scan_context":false},"view":{"kind":"estimated","query":null,"focus_checks":["heavy-query","regression","plan-regression","parameter-sensitive","plan-warnings","memory-grant","missing-index","filtered-scan","scan-heavy","missing-histogram","tuning-advice"],"cost_basis":12.5,"weighed":true,"states_shares":false,"real_work":false,"hottest_cost":null,"hottest_time":null,"timed_total_ms":null,"cost_note":"The plan as a whole is cheap, so no share of its cost is put on one step.","time_note":null,"actual":null,"nodes":[{"id":0,"runs":1.0,"estimated_rows":100.0,"estimated_rows_for_runs":100.0,"rows_out":100.0,"rows_read":null,"misestimate":null,"guess":null,"uncosted":false,"layout_own_share":1.0,"layout_subtree_share":1.0,"cost_share":null,"subtree_cost_share":null,"own_ms":null,"time_share":null,"subtree_time_share":null,"no_share_reason":"The plan as a whole is cheap, so no share of its cost is put on one step.","finding_no_share_reason":"Its estimated cost (12) is too small for a share of it to say where the time goes, but `Seq Scan` reads all of public.orders on every run."}],"insights":[]}}}"###;
const DEADLOCK: &str = include_str!("../tests/data/postgres-deadlock.log");
const SAMPLE_XEL: &[u8] = include_bytes!("../../culprit-plans/src/mssql/test_support/mssql-events.sample.xel");
fn response(value: std::result::Result<String, String>) -> Value {
    serde_json::from_str(&value.unwrap()).unwrap()
}
fn plan() -> Plan {
    PlanRoster::new(&culprit_portable_roster::builtin_roster(), BUILTIN_PLAN_FORMATS)
        .parse(POSTGRES, None, |_, _| {})
        .unwrap()
}

fn compare_fixture(a: &Plan, name_a: &str, b: &Plan, name_b: &str) -> culprit_plans::PlanDiff {
    let roster = culprit_portable_roster::builtin_roster();
    let [a, b] = PlanRoster::new(&roster, &[]).open_pair(a, b).unwrap();
    culprit_plans::compare_plans_in(a, name_a, b, name_b, Default::default(), &roster).unwrap()
}

fn export_fixture(
    plan: &Plan,
    title: &str,
    format: culprit_plans::export::ExportFormat,
    options: &culprit_plans::export::ExportOptions,
    clock: &str,
) -> culprit_plans::export::ExportFile {
    let roster = culprit_portable_roster::builtin_roster();
    let view = PlanRoster::new(&roster, &[]).open(plan).unwrap();
    culprit_plans::export::export_plan_in(view, title, format, options, clock).unwrap()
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
    use culprit_core::EngineRefusal;
    use culprit_plans::PlanFormat;

    let postgres = culprit_portable_roster::builtin_subset(&[ids::POSTGRES]).unwrap();
    let sqlite = culprit_portable_roster::builtin_subset(&[ids::SQLITE]).unwrap();
    let plans = PlanRoster::new(&postgres, BUILTIN_PLAN_FORMATS);
    let unavailable = PlanRoster::new(&postgres, &[]);
    let excluding = PlanRoster::new(&sqlite, BUILTIN_PLAN_FORMATS);
    for hint in ["null", "\"postgres\""] {
        let mut stages = Vec::new();
        let plan = parse_with_roster(POSTGRES, hint, &plans, |step, policy| {
            assert_eq!(policy.id(), ids::POSTGRES);
            assert!(std::ptr::eq(policy.grammar(), postgres.resolve(&ids::POSTGRES).unwrap().grammar()));
            stages.push(step);
        })
        .unwrap();
        assert_eq!(stages, [PlanReadStep::Codec, PlanReadStep::Insights, PlanReadStep::Presentation]);
        assert_eq!(encode(Ok(plan)).unwrap(), POSTGRES_REPLY);
        assert!(matches!(
            parse_with_roster(POSTGRES, hint, &excluding, |_, _| panic!("excluded engine reached a codec")),
            Err(PlanReadError::Refused(EngineRefusal::UnknownEngine { tag })) if tag.as_ref() == "postgres"
        ));
        assert!(matches!(
            parse_with_roster(POSTGRES, hint, &unavailable, |_, _| panic!("missing codec ran")),
            Err(PlanReadError::Refused(EngineRefusal::ParserNotInstalled { id })) if id == ids::POSTGRES
        ));
    }
    assert!(matches!(
        parse_with_roster("[", "\"postgres\"", &excluding, |_, _| panic!("malformed input reached a codec")),
        Err(PlanReadError::Invalid(_))
    ));
    assert!(matches!(
        parse_with_roster(POSTGRES, "null", &PlanRoster::new(&postgres, &[PlanFormat::PostgresText]), |_, _| {}),
        Err(PlanReadError::Refused(EngineRefusal::ParserNotInstalled { .. }))
    ));
}

#[test]
fn diff_abi_keeps_names_explicit_statistics_and_core_unknown_cost_semantics() {
    let a = plan();
    let mut b = a.clone();
    crate::plan_fixture::edit(&mut b, |b| b.total_cost = 0.0);
    b.facts_mut().estimated_cost_unavailable = true;
    crate::plan_fixture::edit(&mut b, |b| b.root.facts_mut().estimated_rows_unavailable = true);
    let context = CompareContext::default();
    let expected = compare_fixture(&a, "earlier", &b, "later");
    let actual = response(diff_plans(
        &serde_json::to_string(&a).unwrap(),
        "earlier",
        &serde_json::to_string(&b).unwrap(),
        "later",
        &serde_json::to_string(&context).unwrap(),
    ));
    assert_eq!(actual["Ok"], serde_json::to_value(expected).unwrap());
    assert!(actual["Ok"]["cost_b"].is_null());
    assert!(actual["Ok"]["cost_ratio"].is_null());
    assert_eq!(response(diff_plans("{}", "a", "{}", "b", "{}"))["Err"]["code"], "invalid_input");
}

#[test]
fn native_companions_keep_the_comparison_and_export_output() {
    use culprit_core::{AnyNativePlan, YugabytePlanFacts, signals::DocdbMetrics};
    use culprit_plans::export::{ExportFormat, ExportOptions};

    let mut a = plan();
    let b = a.clone();
    crate::plan_fixture::edit(&mut a, |plan| plan.engine = ids::YUGABYTE);
    let node = a.root.id;
    a.set_native(Some(AnyNativePlan::Yugabyte(YugabytePlanFacts {
        nodes: [(node, DocdbMetrics { read_requests: Some(0.0), ..Default::default() })].into(),
        ..Default::default()
    })))
    .unwrap();
    let a_json = serde_json::to_string(&a).unwrap();
    let b_json = serde_json::to_string(&b).unwrap();
    let expected = compare_fixture(&a, "earlier", &b, "later");
    let actual = response(diff_plans(&a_json, "earlier", &b_json, "later", "{}"));
    assert_eq!(actual["Ok"], serde_json::to_value(expected).unwrap());
    let clock = "2026-11-22 13:00 UTC";
    let expected = export_fixture(&a, "mixed", ExportFormat::Markdown, &ExportOptions::default(), clock);
    let actual = response(export_plan(&a_json, "mixed", "\"markdown\"", r#"{"redact":true}"#, clock));
    assert_eq!(actual["Ok"], serde_json::to_value(expected).unwrap());
}

#[test]
fn portable_compare_and_export_keep_deep_wire_plans_while_import_stays_bounded() {
    use culprit_plans::export::{ExportFormat, ExportOptions};

    let other = plan();
    let other_json = serde_json::to_string(&other).unwrap();
    let clock = "2026-11-22 13:00 UTC";
    for depth in [56, 57] {
        let branch = r#"{"Node Type":"Result","Total Cost":16,"Plan Rows":100,"Plans":["#.repeat(depth - 1);
        let leaf = r#"{"Node Type":"Seq Scan","Relation Name":"orders","Total Cost":12,"Plan Rows":100}"#;
        let end = "]}".repeat(depth - 1);
        let wire = format!(r#"[{{"Plan":{branch}{leaf}{end}}}]"#);
        let deep = culprit_plans::postgres::parse(&wire, culprit_core::PlanKind::Estimated, None).unwrap();
        assert_eq!(deep.depth(), depth);
        let encoded = serde_json::to_string(&deep).unwrap();
        let compared = response(diff_plans(&encoded, "earlier", &other_json, "later", "{}"));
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
            assert!(imported["Err"]["message"].as_str().unwrap().ends_with(&culprit_core::plan::too_deep().message));
        }
    }
}

#[test]
fn deadlock_abi_is_the_same_core_observation_vector_with_native_clock_and_error_hint() {
    let expected = culprit_plans::parse_deadlocks(DEADLOCK).unwrap();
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
    crate::plan_fixture::edit(&mut plan, |plan| {
        {
            plan.statement = Some("SELECT * FROM orders WHERE token='wasm-private-literal'".into())
        };
        plan.raw = None;
    });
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
fn json_model_and_context_decode_admit_the_existing_byte_bound_and_refuse_one_over_before_deserialization() {
    let limit = culprit_plans::MAX_PLAN_BYTES;
    let mut at_limit = " ".repeat(limit - 2);
    at_limit.push_str("{}");
    let context: CompareContext = decode(&at_limit).unwrap();
    assert!(context.statistics.is_empty() && context.taken_at.is_none());
    at_limit.push(' ');
    // Invalid syntax at the first byte still yields the byte-limit error, proving refusal precedes serde.
    at_limit.replace_range(..1, "!");
    let expected = culprit_core::t!("engine.plans.too_large", size = ((limit + 1) / (1024 * 1024)).to_string());
    let context = decode::<CompareContext>(&at_limit).unwrap_err();
    assert_eq!(context.code, culprit_core::ErrorCode::InvalidInput);
    assert_eq!(context.message, expected);
    let plan = decode::<Plan>(&at_limit).unwrap_err();
    assert_eq!(plan.code, culprit_core::ErrorCode::InvalidInput);
    assert_eq!(plan.message, expected);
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
    let saved = r#"{"root":{"id":"marker-plan"},"engine":"mysql","total_cost":1}"#;
    let xml = "\n<marker-plan value='marker-plan'></wrong>";
    let plan = format!("<ShowPlanXML>{xml}</ShowPlanXML>");
    let deadlock = format!("<deadlock>{xml}</deadlock>");
    for (result, expected) in [
        (
            parse_plan(saved, "null"),
            "This looks like Culprit plan JSON but Culprit couldn't read it: the saved plan does not match the expected shape (invalid data at line 1, column 27)",
        ),
        (diff_plans(saved, "a", saved, "b", "{}"), "invalid data"),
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
    foreign["native"] = serde_json::json!({"engine": "mssql", "facts": {"current_type_schema": {
        "observed_at": "not-a-clock", "status": "restricted", "types": []
    }}});
    let wire = foreign.to_string();
    let original = source.to_string();
    for result in [
        response(diff_plans(&wire, "A", &original, "B", "{}")),
        response(diff_plans(&original, "A", &wire, "B", "{}")),
        response(export_plan(&wire, "Plan", r#""markdown""#, "{}", "2026-10-11T12:00:00Z")),
    ] {
        assert_eq!(result["Err"]["code"], "invalid_input", "{result}");
        assert_eq!(result["Err"]["message"], culprit_core::t!("collection.invalid_source"));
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
    let roster = culprit_portable_roster::builtin_subset(&[ids::MYSQL]).unwrap();
    let scoped = PlanRoster::new(&roster, BUILTIN_PLAN_FORMATS);
    let plan = scoped.parse(input, None, |_, _| {}).unwrap();
    for root in [serde_json::to_value(&plan.root).unwrap(), response(parse_plan(input, "null"))["Ok"]["root"].clone()] {
        let mut objects = Vec::new();
        tables(&root, &mut objects);
        assert_eq!(objects, ["orders", "items", "shipments"]);
    }
}

#[test]
fn diff_abi_does_not_lend_unowned_statistics_to_either_plan() {
    culprit_core::i18n::scope("en", || {
        let mut actual = plan();
        crate::plan_fixture::edit(&mut actual, |actual| {
            actual.kind = culprit_core::PlanKind::Actual;
            actual.root.est_rows = 1.0;
            actual.root.act_rows = Some(2_000.0);
            actual.root.act_executions = Some(1.0);
        });
        let fixture = serde_json::to_string(&actual).unwrap();
        let context = r#"{"statistics":[{"schema":"public","table":"orders","name":"orders_idx","last_updated":null,"rows":1000,"rows_sampled":null,"modifications":500,"auto_created":false}],"taken_at":null}"#;
        let result = response(diff_plans(&fixture, "before", &fixture, "after", context));
        let baseline = response(diff_plans(&fixture, "before", &fixture, "after", "{}"));
        assert_eq!(result, baseline);
        let scenarios = result["Ok"]["scenarios"].as_array().unwrap();
        assert!(scenarios.iter().any(|scenario| scenario["kind"] == "estimates"));
    });
}

#[test]
fn browser_import_keeps_the_56_operator_limit() {
    let full = culprit_portable_roster::builtin_roster();
    let excluding = culprit_portable_roster::builtin_subset(&[ids::SQLITE]).unwrap();
    let base = plan();
    let mut deep = base.clone();
    for _ in 0..culprit_core::MAX_PLAN_DEPTH {
        crate::plan_fixture::edit(&mut deep, |plan| {
            let child = std::mem::replace(&mut plan.root, base.root.clone());
            plan.root.id = child.id + 1;
            plan.root.children.push(child);
        });
    }
    let saved = serde_json::to_string(&deep).unwrap();
    let mut at_limit = base.clone();
    crate::plan_fixture::edit(&mut at_limit, |at_limit| at_limit.root = deep.root.children[0].clone());
    let at_limit = serde_json::to_string(&at_limit).unwrap();
    let native = (0..culprit_core::MAX_PLAN_DEPTH).fold(r#"{"Node Type":"Result"}"#.to_owned(), |node, _| {
        format!(r#"{{"Node Type":"Result","Plans":[{node}]}}"#)
    });
    let native = format!(r#"{{"Plan":{native}}}"#);
    for roster in [&full, &excluding] {
        let plans = PlanRoster::new(roster, BUILTIN_PLAN_FORMATS);
        for hint in ["null", r#""postgres""#] {
            for text in [&native, &saved] {
                let expected =
                    PlanRoster::new(&full, BUILTIN_PLAN_FORMATS).parse(text, None, |_, _| {}).unwrap_err().into_error();
                let error = parse_with_roster(text, hint, &plans, |step, _| panic!("entered {step:?}"))
                    .unwrap_err()
                    .into_error();
                assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(expected).unwrap());
            }
        }
    }
    let admitted: Plan = serde_json::from_value(response(parse_plan(&at_limit, "null"))["Ok"].clone()).unwrap();
    assert_eq!(admitted.depth(), culprit_core::MAX_PLAN_DEPTH);
}

#[test]
fn browser_compare_and_export_accept_live_plan_depth() {
    let excluding = culprit_portable_roster::builtin_subset(&[ids::SQLITE]).unwrap();
    let kind = culprit_core::PlanKind::Estimated;
    let mysql_policy = culprit_portable_roster::builtin_roster().require(&ids::MYSQL).unwrap().plan_policy();
    let format = r#""markdown""#;
    let clock = "2026-11-22T12:30:00Z";
    for depth in culprit_core::MAX_PLAN_DEPTH..=culprit_core::MAX_PLAN_DEPTH + 1 {
        let pg = (1..depth).fold(r#"{"Node Type":"Result","Total Cost":1}"#.to_owned(), |node, _| {
            format!(r#"{{"Node Type":"Result","Total Cost":1,"Plans":[{node}]}}"#)
        });
        let mysql = (2..depth)
            .fold(r#"{"table":{"table_name":"orders","access_type":"ALL"}}"#.to_owned(), |node, _| {
                format!(r#"{{"grouping_operation":{node}}}"#)
            });
        // These are the direct native decoders used by providers, outside standalone import.
        for plan in [
            culprit_plans::postgres::parse(&format!(r#"{{"Plan":{pg}}}"#), kind, None).unwrap(),
            culprit_plans::mysql::parse_in(&format!(r#"{{"query_block":{mysql}}}"#), kind, None, None, mysql_policy)
                .unwrap(),
        ] {
            assert_eq!(plan.depth(), depth);
            let wire = serde_json::to_string(&plan).unwrap();
            assert!(response(diff_plans(&wire, "A", &wire, "B", "{}"))["Ok"].is_object());
            assert!(response(export_plan(&wire, "Plan", format, "{}", clock))["Ok"].is_object());
            let expected: Error =
                culprit_core::EngineRefusal::UnknownEngine { tag: plan.engine.as_str().into() }.into();
            for error in [
                diff_with_roster(&wire, "A", &wire, "B", "{}", &excluding).unwrap_err(),
                export_with_roster(&wire, "Plan", format, "{}", clock, &excluding).unwrap_err(),
            ] {
                assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(&expected).unwrap());
            }
        }
    }
}

#[test]
fn browser_rendering_refuses_a_companion_of_another_owner() {
    let full = culprit_portable_roster::builtin_roster();
    let root_only = culprit_portable_roster::builtin_subset(&[ids::POSTGRES]).unwrap();
    let ordinary = serde_json::to_string(&plan()).unwrap();
    let mut invalid = serde_json::to_value(plan()).unwrap();
    invalid["native"] = serde_json::json!({"engine": "yugabyte", "facts": {"docdb": {"read_requests": 12}}});
    let invalid = invalid.to_string();
    let export = |wire, roster| export_with_roster(wire, "Plan", r#""markdown""#, "{}", "2026-11-22T12:30:00Z", roster);
    let compare = |wire, roster| diff_with_roster(wire, "Before", &ordinary, "After", "{}", roster);
    let expected: Error = culprit_core::EngineRefusal::InvalidSource.into();
    for roster in [&full, &root_only] {
        assert!(export(&ordinary, roster).is_ok());
        assert!(compare(&ordinary, roster).is_ok());
        for error in [export(&invalid, roster).unwrap_err(), compare(&invalid, roster).unwrap_err()] {
            assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(&expected).unwrap());
        }
    }
}

#[test]
fn browser_validates_the_whole_request_before_opening_a_plan_owner() {
    let full = culprit_portable_roster::builtin_roster();
    let excluded = culprit_portable_roster::builtin_subset(&[ids::SQLITE]).unwrap();
    let mut foreign = serde_json::to_value(plan()).unwrap();
    foreign["native"] =
        serde_json::json!({"engine": "mssql", "facts": {"current_type_schema": {"observed_at": "bad-clock"}}});
    let foreign = foreign.to_string();
    let good = serde_json::to_string(&plan()).unwrap();
    let clock = "2026-11-22T12:30:00Z";
    let reply = |error: culprit_core::Error| serde_json::to_value(error).unwrap();
    for roster in [&full, &excluded] {
        let syntax = reply(decode::<Value>("{").unwrap_err());
        let bad_format = reply(decode::<culprit_core::export::ExportFormat>("17").unwrap_err());
        let bad_options = reply(decode::<culprit_core::export::ExportOptions>("false").unwrap_err());
        for got in [
            diff_with_roster(&foreign, "A", "{", "B", "{}", roster).unwrap_err(),
            diff_with_roster(&foreign, "A", &good, "B", "{", roster).unwrap_err(),
        ] {
            assert_eq!(reply(got), syntax);
        }
        for (field, invalid) in [
            ("op", serde_json::json!(17)),
            ("children", serde_json::json!({})),
            ("children", serde_json::json!([null])),
        ] {
            let mut malformed = serde_json::to_value(plan()).unwrap();
            malformed["root"][field] = invalid;
            let malformed = malformed.to_string();
            let shape = reply(PortablePlan::from_wire(&malformed).err().unwrap().into_error());
            for (before, after) in [(&foreign, &malformed), (&malformed, &foreign)] {
                let result = diff_with_roster(before, "A", after, "B", "{}", roster).unwrap_err();
                assert_eq!(reply(result), shape);
            }
        }
        let format = export_with_roster(&foreign, "Plan", "17", "{}", clock, roster).unwrap_err();
        let options = export_with_roster(&foreign, "Plan", r#""html""#, "false", clock, roster).unwrap_err();
        assert_eq!(reply(format), bad_format);
        assert_eq!(reply(options), bad_options);
        assert!(diff_with_roster(&foreign, "A", &good, "B", "{}", roster).is_err());
    }
    assert!(diff_with_roster(&good, "A", &good, "B", "{}", &full).is_ok());
}

#[test]
fn browser_rejects_an_overdeep_portable_operand_before_either_owner() {
    let full = culprit_portable_roster::builtin_roster();
    let excluded = culprit_portable_roster::builtin_subset(&[ids::SQLITE]).unwrap();
    let shallow = serde_json::to_value(plan()).unwrap();
    let leaf = shallow["root"].to_string();
    let excessive = (0..culprit_core::MAX_OWNER_DEPTH)
        .fold(leaf.clone(), |child, _| leaf.replace(r#""children":[]"#, &format!(r#""children":[{child}]"#)));
    let shallow = shallow.to_string();
    let deep = shallow.replacen(&leaf, &excessive, 1);
    assert_ne!(deep, shallow);
    let shape = PortablePlan::from_wire(&deep).err().unwrap().into_error();
    assert_eq!(shape.code, culprit_core::ErrorCode::InvalidInput);
    assert!(shape.hint.is_none());
    let expected = serde_json::to_value(shape).unwrap();
    for roster in [&full, &excluded] {
        for (a, b) in [(&shallow, &deep), (&deep, &shallow)] {
            let error = diff_with_roster(a, "A", b, "B", "{}", roster).unwrap_err();
            assert_eq!(serde_json::to_value(error).unwrap(), expected);
        }
        let error =
            export_with_roster(&deep, "Plan", r#""markdown""#, "{}", "2026-11-22T12:30:00Z", roster).unwrap_err();
        assert_eq!(serde_json::to_value(error).unwrap(), expected);
    }
}
