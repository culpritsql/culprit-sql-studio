use culprit_portable_roster::engine_ids as ids;

use culprit_model::{
    error::Result,
    plan::{PlanKind, PortablePlan},
};
use culprit_plans::{PlanSource, read_plan_in};
use serde_json::{Value, json};

fn verify_depth_under_small_stack(mut plan: Value, read: fn(&Value) -> Result<PortablePlan>) {
    std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(move || {
            // Include the plan envelope in the reader's JSON nesting budget.
            plan["extra"] = (0..126).fold(Value::Null, |value, _| Value::Array(vec![value]));
            assert!(read(&plan).is_ok(), "127 containers fit the text reader's nesting limit");
            let nested = plan["extra"].take();
            plan["extra"] = Value::Array(vec![nested]);
            let error = match read(&plan) {
                Ok(_) => panic!("a programmatic plan with 128 containers was accepted"),
                Err(error) => error,
            };
            assert_eq!(error.message, culprit_model::t!("plans.parse.data"));
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn postgres_value_checks_nesting_before_reading_properties() {
    verify_depth_under_small_stack(json!({"Plan": {"Node Type": "Result", "Total Cost": 1}}), |value| {
        culprit_postgres_portable::plan::from_value(value, PlanKind::Estimated, None, None).map(|parsed| parsed.plan)
    });
}

#[test]
fn mariadb_text_keeps_both_join_members_at_the_original_depth_limit() {
    fn document(extra_containers: usize) -> String {
        let unused = format!("{}null{}", "[".repeat(extra_containers), "]".repeat(extra_containers));
        format!(
            r#"{{"query_block":{{"table":{{"table_name":"orders","access_type":"range","rows":4,"extra":{unused}}},"block-nl-join":{{"table":{{"table_name":"items","access_type":"ALL","rows":10}},"join_type":"BNL"}}}}}}"#
        )
    }

    let roster = culprit_portable_roster::builtin_subset(&[ids::MYSQL]).unwrap();
    let scoped = crate::plan_io::scope(&roster);
    let at_limit = document(124);
    let wrapped = serde_json::json!({"EXPLAIN": at_limit}).to_string();
    let array = format!("[{}]", document(123));
    let shallow = document(0);
    let direct = |text: &str| direct_mysql(text).unwrap();
    let imported = |text: &str| read_plan_in(text, PlanSource::Detect, true, scoped, |_, _| {}).unwrap();
    let direct_shallow = direct(&shallow);
    let scoped_shallow = imported(&shallow);
    assert_eq!(objects(&direct_shallow), ["orders", "items"]);
    assert_eq!(objects(&scoped_shallow), objects(&direct_shallow));
    for (plan, expected) in [
        (direct(&at_limit), &direct_shallow),
        (imported(&at_limit).portable().clone(), scoped_shallow.portable()),
        (imported(&wrapped).portable().clone(), scoped_shallow.portable()),
        (imported(&array).portable().clone(), scoped_shallow.portable()),
    ] {
        assert_eq!(plan.facts().flavor.as_deref(), Some("MariaDB"));
        assert_eq!(objects(&plan), objects(expected));
    }

    let too_deep = document(125);
    let direct = direct_mysql(&too_deep).unwrap_err();
    let browser = read_plan_in(&too_deep, PlanSource::Detect, true, scoped, |step, _| panic!("unexpected {step:?}"))
        .unwrap_err()
        .into_error();
    for error in [direct, browser] {
        assert!(error.message.contains("invalid syntax"), "{error}");
        assert!(!serde_json::to_string(&error).unwrap().contains("items"));
    }
}

fn objects(plan: &PortablePlan) -> Vec<&str> {
    plan.nodes().into_iter().filter_map(|node| node.object.as_deref()).collect()
}

#[test]
fn terminal_scalar_reaches_all_381_normalized_containers() {
    let leaf = r#"{"table":null,"block-nl-join":null}"#;
    let build = |depth: usize| {
        let branch = (1..depth).fold(leaf.to_string(), |body, _| format!(r#"{{"table":{body},"block-nl-join":null}}"#));
        format!(
            r#"{{"query_block":{{"table":{{"table_name":"orders","access_type":"ALL","rows":1}}}},"table":{branch},"block-nl-join":null}}"#
        )
    };
    let now = build(126);
    let roster = culprit_portable_roster::builtin_subset(&[ids::MYSQL]).unwrap();
    let scoped = crate::plan_io::scope(&roster);
    let shallow = build(1);
    assert_eq!(objects(&direct_mysql(&now).unwrap()), objects(&direct_mysql(&shallow).unwrap()));
    assert_eq!(
        objects(&read_plan_in(&now, PlanSource::Detect, true, scoped, |_, _| {}).unwrap()),
        objects(&read_plan_in(&shallow, PlanSource::Detect, true, scoped, |_, _| {}).unwrap())
    );
}

#[test]
fn the_mysql_text_budget_counts_original_bytes() {
    let prefix = r#"{"query_block":{"cost_info":{"query_cost":"1"},"table":{"table_name":"orders","access_type":"ALL","rows_examined_per_scan":1}},"unused":[1e9,""#;
    let suffix = r#""]}"#;
    let raw = format!("{prefix}{}{suffix}", "x".repeat(culprit_plans::MAX_PLAN_BYTES - prefix.len() - suffix.len()));
    assert_eq!(raw.len(), culprit_plans::MAX_PLAN_BYTES);
    let normalized: Value = serde_json::from_str(&raw).unwrap();
    assert!(serde_json::to_string(&normalized).unwrap().len() > culprit_plans::MAX_PLAN_BYTES);
    drop(normalized);
    let roster = culprit_portable_roster::builtin_subset(&[ids::MYSQL]).unwrap();
    let scoped = crate::plan_io::scope(&roster);
    assert_eq!(objects(&direct_mysql(&raw).unwrap()), ["orders"]);
    let imported = read_plan_in(&raw, PlanSource::Detect, true, scoped, |_, _| {}).unwrap();
    assert_eq!(objects(&imported), ["orders"]);
    assert!(imported.raw.is_none(), "JSON string overhead must not make an accepted plan impossible to save");
    assert!(culprit_plans::can_reopen_in(&imported, scoped).unwrap());
    assert!(
        read_plan_in(&(raw + " "), PlanSource::Detect, true, scoped, |step, _| panic!("entered {step:?}")).is_err()
    );
}

fn direct_mysql(text: &str) -> Result<PortablePlan> {
    let policy = crate::fixture_admission::fixture_engine(ids::MYSQL).plan_policy();
    culprit_mysql_portable::plan::parse_json_in(text, PlanKind::Estimated, None, None, policy)
}

#[test]
fn saved_plan_walk_is_bounded_on_a_small_worker() {
    use culprit_core::{Report, ResolvedSnapshot};
    use culprit_model::{EngineRefusal, ValueAdmissionError};

    fn set_plan_depth(plan: &mut culprit_portable_roster::BuiltinPlan, depth: usize) {
        let fields = crate::fixture_admission::unary_plan_fields(plan, depth);
        plan.replace_tree(fields.root, &Default::default()).unwrap();
        assert_eq!(plan.depth(), depth);
    }

    const CHILD: &str = "CULPRIT_OWNER_DEPTH_TEST_CHILD";
    const TEST: &str = "plan_boundary::depth::saved_plan_walk_is_bounded_on_a_small_worker";
    if std::env::var_os(CHILD).is_none() {
        let output = culprit_process::fixture::Fixture::test(TEST).env(CHILD, "1").output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        return;
    }

    let mut report: Report =
        serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.report.json")).unwrap();
    let mut at_limit = report.snapshot.queries().iter().find_map(|query| query.plan.clone()).unwrap();
    set_plan_depth(&mut at_limit, culprit_model::plan::MAX_PLAN_DEPTH);
    let mut too_deep = at_limit.clone();
    set_plan_depth(&mut too_deep, usize::from(culprit_model::engine_owners::MAX_OWNER_DEPTH) + 32);
    let mut input = report.snapshot.clone();
    input.workload.as_mut().unwrap().queries[0].plan = Some(at_limit.clone());
    report.evidence = Some(culprit_core::ReportEvidence {
        input: Box::new(input.clone()),
        collected: Some(Box::new(input)),
        recorded_changes: Vec::new(),
    });

    let roster = culprit_portable_roster::builtin_subset(&[ids::SQLITE]).unwrap();
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn_scoped(scope, || {
                assert_eq!(roster.admit_value(&at_limit), Ok(()));
                assert_eq!(roster.admit_value(&report), Ok(()));
                assert_eq!(roster.admit_value(&too_deep), Err(ValueAdmissionError::DepthLimit));
            })
            .unwrap()
            .join()
            .unwrap();
    });

    report.snapshot.workload.as_mut().unwrap().queries[0].plan = Some(too_deep);
    assert_eq!(roster.admit_value(&report), Err(ValueAdmissionError::DepthLimit));
    assert_eq!(ResolvedSnapshot::resolve(&report.snapshot, &roster).err(), Some(EngineRefusal::DepthLimit));
    assert_eq!(culprit_core::ResolvedReport::resolve(&report, &roster).err(), Some(EngineRefusal::DepthLimit));
    let open_error =
        ResolvedSnapshot::open(&report.snapshot, &roster, roster.require(&ids::SQLITE).unwrap()).err().unwrap();
    assert_eq!(
        serde_json::to_value(open_error).unwrap(),
        serde_json::to_value(culprit_model::error::Error::from(EngineRefusal::InvalidSource)).unwrap()
    );

    report.snapshot.server.engine = ids::MYSQL;
    report.snapshot.identity.as_mut().unwrap().engine = ids::MYSQL;
    assert_eq!(ResolvedSnapshot::resolve(&report.snapshot, &roster).err(), Some(EngineRefusal::DepthLimit));
    assert_eq!(culprit_core::ResolvedReport::resolve(&report, &roster).err(), Some(EngineRefusal::DepthLimit));
}
