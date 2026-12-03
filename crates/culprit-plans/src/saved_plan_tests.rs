use crate::{PlanFormat, parse_plan};
use culprit_core::{MAX_PLAN_DEPTH, Plan, t};

// With these Sort facts, the first subtree that exceeds serde_json's nesting limit is 63 levels deep.
const FIRST_DEPTH_PAST_JSON_LIMIT: usize = 63;

fn unary_plan(depth: usize) -> Plan {
    let mut plan = crate::mysql::tree::parse("-> Sort", None, None).unwrap();
    let leaf = plan.root.clone();
    for _ in 1..depth {
        let child = std::mem::replace(&mut plan.root, leaf.clone());
        plan.root.children.push(child);
    }
    plan
}

#[test]
fn a_saved_plan_reopens_at_the_depth_limit_on_a_worker_stack() {
    std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(|| {
            let saved = serde_json::to_string(&unary_plan(MAX_PLAN_DEPTH)).unwrap();
            assert_eq!(parse_plan(&saved).unwrap().depth(), MAX_PLAN_DEPTH);

            let depth_error = t!(
                "engine.plans.unreadable",
                format = PlanFormat::Culprit.label(),
                why = culprit_core::plan::too_deep().message
            );
            for depth in MAX_PLAN_DEPTH + 1..=70 {
                let input = serde_json::to_string(&unary_plan(depth)).unwrap();
                let error = parse_plan(&input).unwrap_err();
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
    assert_eq!(parse_plan(&saved.to_string()).unwrap().depth(), 2);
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
            parse_plan(&input).unwrap_err().message,
            t!("engine.plans.unreadable", format = PlanFormat::Culprit.label(), why = reason),
        );
    }
}

#[test]
fn scoped_ingress_checks_operator_depth_before_owner_or_codec() {
    use crate::admission::{BUILTIN_PLAN_FORMATS, PlanReadError, PlanRoster};
    use culprit_core::{Engine, EngineRefusal, Roster};

    let postgres = culprit_core::builtin_roster();
    let sqlite = Roster::new([Engine::Sqlite]).unwrap();
    let make_native = |depth| {
        let leaf = r#"{"Node Type":"Result","Total Cost":1}"#.to_owned();
        let root =
            (1..depth).fold(leaf, |node, _| format!(r#"{{"Node Type":"Result","Total Cost":1,"Plans":[{node}]}}"#));
        format!(r#"[{{"Plan":{root}}}]"#)
    };
    let native = make_native(MAX_PLAN_DEPTH + 1);
    assert!(serde_json::from_str::<serde_json::Value>(&native).is_ok(), "below JSON's preceding container limit");
    let plan = unary_plan(MAX_PLAN_DEPTH + 1);
    let saved = serde_json::to_string(&plan).unwrap();
    let too_deep = unary_plan(usize::from(culprit_core::MAX_OWNER_DEPTH) + 1);
    let expected = culprit_core::plan::too_deep();
    for (roster, codecs) in [(&postgres, BUILTIN_PLAN_FORMATS), (&sqlite, BUILTIN_PLAN_FORMATS), (&postgres, &[][..])] {
        let plans = PlanRoster::new(roster, codecs);
        for input in [&native, &saved] {
            let error = plans.parse(input, None, |step, _| panic!("entered {step:?}")).unwrap_err();
            let PlanReadError::Invalid(error) = error else { panic!("unexpected {error:?}") };
            assert_eq!(error.code, expected.code);
            assert!(error.message.contains(&expected.message), "{error}");
            assert!(error.hint.is_none());
        }
        assert_eq!(plans.open(&plan).err(), roster.resolve(&plan.engine).err());
        assert_eq!(plans.open(&too_deep).err(), Some(EngineRefusal::DepthLimit));
        assert_eq!(plans.open_pair(&plan, &too_deep).err(), Some(EngineRefusal::DepthLimit));
        assert_eq!(plans.open_pair(&too_deep, &plan).err(), Some(EngineRefusal::DepthLimit));
    }
    let shallow = make_native(MAX_PLAN_DEPTH);
    assert_eq!(
        PlanRoster::new(&postgres, BUILTIN_PLAN_FORMATS).parse(&shallow, None, |_, _| {}).unwrap().depth(),
        MAX_PLAN_DEPTH
    );
    let excluded = PlanRoster::new(&sqlite, BUILTIN_PLAN_FORMATS).parse(&shallow, None, |_, _| {}).unwrap_err();
    assert!(matches!(excluded, PlanReadError::Refused(EngineRefusal::UnknownEngine { .. })));
}
