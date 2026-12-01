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
                    assert_eq!(error.message, t!("engine.plans.unrecognized.json"), "depth {depth}");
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

#[cfg(feature = "telemetry")]
#[test]
fn a_plan_embedded_in_a_saved_report_decodes_on_a_worker_stack() {
    let mut report: serde_json::Value =
        serde_json::from_str(include_str!("../../../fixtures/mysql-demo.report.json")).unwrap();
    report["snapshot"]["workload"]["queries"][0]["plan"] = serde_json::to_value(unary_plan(MAX_PLAN_DEPTH)).unwrap();
    let bytes = serde_json::to_vec(&report).unwrap();
    std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            // Snapshot/history readers use the streaming decoder; report storage expands a JSON
            // value before decoding the same model.
            for read in [serde_json::from_slice::<culprit_core::Report>(&bytes), serde_json::from_value(report)] {
                let report = read.unwrap();
                assert_eq!(report.snapshot.queries()[0].plan.as_ref().unwrap().depth(), MAX_PLAN_DEPTH);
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
    let missing = t!("engine.plans.other_version", why = "missing field `id` at line 1 column 10");
    for (root, reason) in [
        (r#"{"id":1,"id":2}"#, "duplicate field `id` at line 1 column 20"),
        (r#"{"children":[{"id":1,"id":2}]}"#, "duplicate field `id` at line 1 column 33"),
        (r#"{"id":"x"}"#, r#"invalid type: string "x", expected u32 at line 1 column 17"#),
        ("{}", missing.as_str()),
    ] {
        let input = format!(r#"{{"root":{root},"engine":"mysql","total_cost":1}}"#);
        assert_eq!(
            parse_plan(&input).unwrap_err().message,
            t!("engine.plans.unreadable", format = PlanFormat::Culprit.label(), why = reason),
        );
    }
}
