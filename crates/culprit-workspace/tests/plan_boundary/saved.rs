use culprit_core::engines::ids;

use crate::{PlanFormat, parse_fixture_plan};
use culprit_core::{EngineId, MAX_PLAN_DEPTH, Plan, t};

// With these Sort facts, the first subtree that exceeds serde_json's nesting limit is 63 levels deep.
const FIRST_DEPTH_PAST_JSON_LIMIT: usize = 63;

fn unary_plan(depth: usize) -> Plan {
    let mut plan = crate::mysql::tree::parse("-> Sort", None, None).unwrap();
    let leaf = plan.root.clone();
    for _ in 1..depth {
        super::edit(&mut plan, |plan| {
            let child = std::mem::replace(&mut plan.root, leaf.clone());
            plan.root.id = child.id + 1;
            plan.root.children.push(child);
        });
    }
    plan
}

#[test]
fn a_saved_plan_reopens_at_the_depth_limit_on_a_worker_stack() {
    std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(|| {
            let saved = serde_json::to_string(&unary_plan(MAX_PLAN_DEPTH)).unwrap();
            assert_eq!(parse_fixture_plan(&saved).unwrap().depth(), MAX_PLAN_DEPTH);

            let depth_error = t!(
                "engine.plans.unreadable",
                format = PlanFormat::Culprit.label(),
                why = culprit_core::plan::too_deep().message
            );
            for depth in MAX_PLAN_DEPTH + 1..=70 {
                let input = serde_json::to_string(&unary_plan(depth)).unwrap();
                let error = parse_fixture_plan(&input).unwrap_err();
                if depth < FIRST_DEPTH_PAST_JSON_LIMIT {
                    assert_eq!(error.message, depth_error, "depth {depth}");
                } else {
                    assert!(error.message.contains("invalid syntax at line 1, column "), "depth {depth}: {error}");
                    assert_eq!(error.hint, Some(t!("engine.plans.unrecognized.hint")));
                }
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn the_model_reader_keeps_the_json_nesting_limit_on_a_512_kib_stack() {
    std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(|| {
            for depth in MAX_PLAN_DEPTH..=FIRST_DEPTH_PAST_JSON_LIMIT {
                let saved = serde_json::to_string(&unary_plan(depth)).unwrap();
                let read = serde_json::from_str::<Plan>(&saved);
                if depth < FIRST_DEPTH_PAST_JSON_LIMIT {
                    assert_eq!(read.unwrap().depth(), depth);
                } else {
                    assert!(read.unwrap_err().to_string().starts_with("recursion limit exceeded at line 1 column "));
                }
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn unknown_fields_in_a_saved_plan_and_its_operators_are_ignored() {
    let mut saved = serde_json::to_value(unary_plan(2)).unwrap();
    saved["extra"] = true.into();
    saved["root"]["children"][0]["extra"] = true.into();
    assert_eq!(parse_fixture_plan(&saved.to_string()).unwrap().depth(), 2);
}

#[test]
fn saved_plan_field_errors_keep_their_source_positions() {
    for (root, column) in
        [(r#"{"id":1,"id":2}"#, 20), (r#"{"children":[{"id":1,"id":2}]}"#, 33), (r#"{"id":"x"}"#, 17), ("{}", 10)]
    {
        let input = format!(r#"{{"root":{root},"engine":"mysql","total_cost":1}}"#);
        let reason =
            format!("the saved plan does not match the expected shape (invalid data at line 1, column {column})");
        assert_eq!(
            parse_fixture_plan(&input).unwrap_err().message,
            t!("engine.plans.unreadable", format = PlanFormat::Culprit.label(), why = reason),
        );
    }
}

#[test]
fn scoped_ingress_checks_operator_depth_before_owner_or_codec() {
    use crate::admission::{BUILTIN_PLAN_FORMATS, PlanReadError, PlanRoster};
    use culprit_core::EngineRefusal;

    let full = culprit_portable_roster::builtin_roster();
    let sqlite = culprit_portable_roster::builtin_subset(&[ids::SQLITE]).unwrap();
    let make_native = |depth| {
        let leaf = r#"{"Node Type":"Result","Total Cost":1}"#.to_owned();
        let root =
            (1..depth).fold(leaf, |node, _| format!(r#"{{"Node Type":"Result","Total Cost":1,"Plans":[{node}]}}"#));
        format!(r#"[{{"Plan":{root}}}]"#)
    };
    let make_saved = |depth| {
        let mut plan = crate::fixture_admission::parse_plan_fixture(&make_native(1)).unwrap();
        let leaf = plan.root.clone();
        for _ in 1..depth {
            super::edit(&mut plan, |plan| {
                let child = std::mem::replace(&mut plan.root, leaf.clone());
                plan.root.id = child.id + 1;
                plan.root.children.push(child);
            });
        }
        serde_json::to_string(&plan).unwrap()
    };
    let native = make_native(MAX_PLAN_DEPTH + 1);
    assert!(serde_json::from_str::<serde_json::Value>(&native).is_ok(), "below JSON's preceding container limit");
    let saved = make_saved(MAX_PLAN_DEPTH + 1);
    let plan: Plan = serde_json::from_str(&saved).unwrap();
    let too_deep = unary_plan(usize::from(culprit_core::MAX_OWNER_DEPTH) + 1);
    let expected = [&native, &saved]
        .map(|input| serde_json::to_value(crate::fixture_admission::parse_plan_fixture(input).unwrap_err()).unwrap());
    for (roster, codecs) in [(&full, BUILTIN_PLAN_FORMATS), (&sqlite, BUILTIN_PLAN_FORMATS), (&full, &[][..])] {
        let plans = PlanRoster::new(roster, codecs);
        for hint in [None, Some(ids::POSTGRES)] {
            for (input, expected) in [&native, &saved].into_iter().zip(&expected) {
                let error = plans.parse(input, hint.clone(), |step, _| panic!("entered {step:?}")).unwrap_err();
                let PlanReadError::Invalid(error) = error else { panic!("unexpected {error:?}") };
                assert_eq!(&serde_json::to_value(error).unwrap(), expected);
            }
        }
        assert_eq!(plans.open(&plan).err(), roster.resolve(&plan.engine).err());
        assert_eq!(plans.open(&too_deep).err(), Some(EngineRefusal::DepthLimit));
        assert_eq!(plans.open_pair(&plan, &too_deep).err(), Some(EngineRefusal::DepthLimit));
        assert_eq!(plans.open_pair(&too_deep, &plan).err(), Some(EngineRefusal::DepthLimit));
    }
    let shallow = make_native(MAX_PLAN_DEPTH);
    let shallow_wire = make_saved(MAX_PLAN_DEPTH);
    for hint in [None, Some(ids::POSTGRES)] {
        for input in [&shallow, &shallow_wire] {
            let mut codec_calls = 0;
            let admitted = PlanRoster::new(&full, BUILTIN_PLAN_FORMATS)
                .parse(input, hint.clone(), |step, _| {
                    codec_calls += usize::from(step == crate::admission::PlanReadStep::Codec)
                })
                .unwrap();
            assert_eq!(admitted.depth(), MAX_PLAN_DEPTH);
            assert_eq!(codec_calls, 1);
            let excluded = PlanRoster::new(&sqlite, BUILTIN_PLAN_FORMATS)
                .parse(input, hint.clone(), |step, _| panic!("entered {step:?}"))
                .unwrap_err();
            assert!(
                matches!(excluded, PlanReadError::Refused(EngineRefusal::UnknownEngine { tag }) if tag.as_ref() == "postgres")
            );
        }
    }
}

#[test]
fn native_xml_text_graph_and_v1_json_check_depth_before_membership() {
    use crate::admission::{BUILTIN_PLAN_FORMATS, PlanReadError, PlanRoster};
    use culprit_core::EngineRefusal;
    use serde_json::json;

    fn showplan(depth: usize) -> String {
        let leaf = r#"<RelOp NodeId="0" PhysicalOp="Table Scan" EstimateRows="1" EstimatedTotalSubtreeCost="1"/>"#;
        let root = (1..depth).fold(leaf.to_string(), |child, id| {
            format!(r#"<RelOp NodeId="{id}" PhysicalOp="Filter" EstimateRows="1" EstimatedTotalSubtreeCost="1"><Filter>{child}</Filter></RelOp>"#)
        });
        format!(
            "<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple><QueryPlan>{root}</QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"
        )
    }

    fn postgres_text(depth: usize) -> String {
        let mut text = "Result  (cost=0.00..1.00 rows=1 width=4)\n".to_string();
        for col in 1..depth {
            text.push_str(&format!("{:indent$}-> Result  (cost=0.00..1.00 rows=1 width=4)\n", "", indent = col * 6));
        }
        text
    }

    fn mysql_text(depth: usize) -> String {
        (0..depth).map(|col| format!("{:indent$}-> Sort  (cost=1 rows=1)\n", "", indent = col * 4)).collect()
    }

    fn sqlite_rows(depth: usize) -> String {
        (1..=depth).map(|id| format!("{id}|{}|0|SCAN orders\n", id - 1)).collect()
    }

    fn clickhouse_flat(depth: usize) -> String {
        let steps: Vec<_> = (1..=depth)
            .map(|id| {
                json!({
                    "NodeId": id.to_string(),
                    "NodeType": "Expression",
                    "Children": if id == depth { vec![] } else { vec![(id + 1).to_string()] },
                })
            })
            .collect();
        json!({"Version":1,"Root":"1","Nodes":steps}).to_string()
    }

    fn mysql_v1(depth: usize) -> String {
        let leaf = json!({"table":{"table_name":"orders","access_type":"ALL","rows_examined_per_scan":1}});
        let root = (2..depth).fold(leaf, |child, _| json!({"grouping_operation":child}));
        json!({"query_block":root}).to_string()
    }

    fn maria_v1(depth: usize) -> String {
        let leaf = json!({"table":{"table_name":"orders","access_type":"ALL","rows":1}});
        let mut root = (2..depth).fold(leaf, |child, _| json!({"filesort":child}));
        root["r_loops"] = 1.into();
        json!({"query_block":root}).to_string()
    }

    let full = culprit_portable_roster::builtin_roster();
    let empty = culprit_portable_roster::builtin_subset(&[]).unwrap();
    let reader = PlanRoster::new(&full, BUILTIN_PLAN_FORMATS);
    let excluded = PlanRoster::new(&empty, BUILTIN_PLAN_FORMATS);
    type ShapeCase = (&'static str, EngineId, fn(usize) -> String, usize, usize);
    let cases: [ShapeCase; 7] = [
        ("Showplan XML", ids::MSSQL, showplan, MAX_PLAN_DEPTH, MAX_PLAN_DEPTH),
        ("PostgreSQL text", ids::POSTGRES, postgres_text, MAX_PLAN_DEPTH, MAX_PLAN_DEPTH),
        ("MySQL tree", ids::MYSQL, mysql_text, MAX_PLAN_DEPTH, MAX_PLAN_DEPTH),
        ("SQLite rows", ids::SQLITE, sqlite_rows, 32, 33),
        ("ClickHouse recorded JSON", ids::CLICKHOUSE, clickhouse_flat, MAX_PLAN_DEPTH, MAX_PLAN_DEPTH),
        ("MySQL v1", ids::MYSQL, mysql_v1, MAX_PLAN_DEPTH, MAX_PLAN_DEPTH),
        ("MariaDB v1", ids::MYSQL, maria_v1, MAX_PLAN_DEPTH, MAX_PLAN_DEPTH),
    ];
    for (name, id, make, maximum, saved_depth) in cases {
        let supported = make(maximum);
        let excessive = make(maximum + 1);
        let expected =
            serde_json::to_value(crate::fixture_admission::parse_plan_fixture(&excessive).unwrap_err()).unwrap();
        let good = reader.parse(&supported, None, |_, _| {}).unwrap_or_else(|error| panic!("{name}: {error:?}"));
        assert_eq!(good.depth(), saved_depth, "{name}");
        let no_owner = excluded.parse(&supported, None, |step, _| panic!("{name} entered {step:?}")).unwrap_err();
        assert!(
            matches!(no_owner, PlanReadError::Refused(EngineRefusal::UnknownEngine { tag }) if tag.as_ref() == id.as_str())
        );
        let without_codec = PlanRoster::new(&full, &[]);
        let refused = [&reader, &excluded, &without_codec].map(|reader| {
            let error = reader.parse(&excessive, None, |step, _| panic!("{name} entered {step:?}")).unwrap_err();
            assert!(matches!(error, PlanReadError::Invalid(_)), "{name}: {error:?}");
            serde_json::to_value(error.into_error()).unwrap()
        });
        for error in refused {
            assert_eq!(error, expected, "{name}");
            assert!(error["hint"].is_null(), "{name}: {error:?}");
        }
    }
}

#[test]
fn saved_pair_rejects_duplicate_ids_and_wrong_companions_before_codec_entry() {
    use crate::admission::{BUILTIN_PLAN_FORMATS, PlanReadError, PlanRoster};
    use culprit_core::EngineRefusal;

    let roster = culprit_portable_roster::builtin_roster();
    let reader = PlanRoster::new(&roster, BUILTIN_PLAN_FORMATS);
    let valid = serde_json::to_value(unary_plan(2)).unwrap();
    let mut duplicate = valid.clone();
    duplicate["root"]["children"][0]["id"] = duplicate["root"]["id"].clone();
    let mut foreign = valid.clone();
    foreign["native"] = serde_json::json!({"engine": "mssql", "facts": {"current_type_schema": false}});

    for wire in [duplicate, foreign] {
        assert!(matches!(
            reader.decode_portable(&wire.to_string(), |_, _| panic!("malformed pair entered the codec")),
            Err(PlanReadError::Refused(EngineRefusal::InvalidSource)),
        ));
    }
    assert!(reader.decode_portable(&valid.to_string(), |_, _| {}).is_ok());
}
