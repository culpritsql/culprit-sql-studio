use culprit_core::engines::ids;

use culprit_core::{Plan, PlanKind, Result};
use serde_json::{Value, json};

fn verify_depth_under_small_stack(mut plan: Value, read: fn(&Value) -> Result<Plan>) {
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
            assert_eq!(error.message, culprit_core::t!("plans.parse.data"));
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn postgres_value_checks_nesting_before_reading_properties() {
    verify_depth_under_small_stack(json!({"Plan": {"Node Type": "Result", "Total Cost": 1}}), |value| {
        crate::postgres::from_value(value, PlanKind::Estimated, None)
    });
}

#[test]
fn yugabyte_value_checks_nesting_before_enriching_the_plan() {
    verify_depth_under_small_stack(json!({"Plan": {"Node Type": "Result", "Total Cost": 1}}), |value| {
        crate::yugabyte::from_value(value, PlanKind::Estimated, None)
    });
}

#[test]
fn mariadb_value_checks_nesting_before_looking_for_runtime_members() {
    verify_depth_under_small_stack(
        json!({"query_block": {"table": {"table_name": "orders", "access_type": "ALL", "rows": 1}}}),
        |value| crate::mysql::plan_maria::read_mariadb_fixture(value, "", PlanKind::Estimated, None, None),
    );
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
    let scoped = crate::admission::PlanRoster::new(&roster, crate::admission::BUILTIN_PLAN_FORMATS);
    let at_limit = document(124);
    let wrapped = serde_json::json!({"EXPLAIN": at_limit}).to_string();
    let array = format!("[{}]", document(123));
    let shallow = document(0);
    let direct = |text: &str| crate::mysql::read_mysql_fixture(text, PlanKind::Estimated, None, None).unwrap();
    let imported = |text: &str| scoped.parse(text, None, |_, _| {}).unwrap();
    let direct_shallow = direct(&shallow);
    let scoped_shallow = imported(&shallow);
    assert_eq!(objects(&direct_shallow), ["orders", "items"]);
    assert_eq!(objects(&scoped_shallow), objects(&direct_shallow));
    for (plan, expected) in [
        (direct(&at_limit), &direct_shallow),
        (imported(&at_limit), &scoped_shallow),
        (imported(&wrapped), &scoped_shallow),
        (imported(&array), &scoped_shallow),
    ] {
        assert_eq!(plan.facts().flavor.as_deref(), Some("MariaDB"));
        assert_eq!(objects(&plan), objects(expected));
    }

    let too_deep = document(125);
    let direct = crate::mysql::read_mysql_fixture(&too_deep, PlanKind::Estimated, None, None).unwrap_err();
    let browser = scoped.parse(&too_deep, None, |step, _| panic!("unexpected {step:?}")).unwrap_err().into_error();
    for error in [direct, browser] {
        assert!(error.message.contains("invalid syntax"), "{error}");
        assert!(!serde_json::to_string(&error).unwrap().contains("items"));
    }
}

#[test]
fn mariadb_programmatic_values_have_a_work_limit_even_without_deep_nesting() {
    use crate::mysql::plan_maria::is_mariadb;
    let mut value = json!({"query_block": {"table": {"table_name": "orders", "access_type": "ALL", "rows": 1}}});
    // Root, query block, table, three scalar fields and the extra array are seven visits.
    value["extra"] = Value::Array(vec![Value::Null; 1_048_576 - 7]);
    assert!(is_mariadb(&value));
    assert!(crate::mysql::plan_maria::read_mariadb_fixture(&value, "", PlanKind::Estimated, None, None).is_ok());
    value["private-plan-sample"] = true.into();
    assert!(!is_mariadb(&value));
    let error =
        crate::mysql::plan_maria::read_mariadb_fixture(&value, "", PlanKind::Estimated, None, None).unwrap_err();
    assert_eq!(error.message, culprit_core::t!("plans.parse.data"));
    assert!(!serde_json::to_string(&error).unwrap().contains("private-plan-sample"));
}

#[test]
fn mariadb_detector_bounds_a_programmatic_depth_on_a_small_stack() {
    use crate::mysql::plan_maria::is_mariadb;
    let marker = json!({"table": {"table_name": "orders", "access_type": "ALL", "rows": 1}});
    let admitted = (0..125).fold(marker, |value, _| Value::Array(vec![value]));
    // Build and drop the deeply nested Value on this thread. The detector only borrows it.
    let refused = Value::Array(vec![admitted.clone()]);
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn_scoped(scope, || {
                assert!(is_mariadb(&admitted), "127 containers");
                assert!(!is_mariadb(&refused), "128 containers");
                assert!(!is_mariadb(&json!({"r_rows": 1, "r_loops": 1, "cost_info": {}})));
            })
            .unwrap()
            .join()
            .unwrap();
    });
}

fn objects(plan: &Plan) -> Vec<&str> {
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
    let normalized = crate::mysql::json_members::parse(&now).unwrap();
    let mut cursor = &normalized;
    for _ in 0..127 {
        cursor = cursor.get("nested_loop").unwrap().as_array().unwrap()[0].get("table").unwrap();
    }
    assert!(cursor.is_null(), "three containers for each of the 127 raw objects");
    crate::value_depth::require_normalized_mariadb_depth(&normalized).unwrap();
    assert!(crate::value_depth::require_normalized_mariadb_depth(&Value::Array(vec![normalized])).is_err());
    assert!(crate::mysql::json_members::parse(&build(127)).is_err());

    let roster = culprit_portable_roster::builtin_subset(&[ids::MYSQL]).unwrap();
    let scoped = crate::admission::PlanRoster::new(&roster, crate::admission::BUILTIN_PLAN_FORMATS);
    let shallow = build(1);
    assert_eq!(
        objects(&crate::mysql::read_mysql_fixture(&now, PlanKind::Estimated, None, None).unwrap()),
        objects(&crate::mysql::read_mysql_fixture(&shallow, PlanKind::Estimated, None, None).unwrap())
    );
    assert_eq!(
        objects(&scoped.parse(&now, None, |_, _| {}).unwrap()),
        objects(&scoped.parse(&shallow, None, |_, _| {}).unwrap())
    );
}

#[test]
fn the_mysql_text_budget_counts_original_bytes() {
    let prefix = r#"{"query_block":{"cost_info":{"query_cost":"1"},"table":{"table_name":"orders","access_type":"ALL","rows_examined_per_scan":1}},"unused":[1e9,""#;
    let suffix = r#""]}"#;
    let raw = format!("{prefix}{}{suffix}", "x".repeat(crate::MAX_PLAN_BYTES - prefix.len() - suffix.len()));
    assert_eq!(raw.len(), crate::MAX_PLAN_BYTES);
    let normalized: Value = serde_json::from_str(&raw).unwrap();
    assert!(serde_json::to_string(&normalized).unwrap().len() > crate::MAX_PLAN_BYTES);
    drop(normalized);
    let roster = culprit_portable_roster::builtin_subset(&[ids::MYSQL]).unwrap();
    let scoped = crate::admission::PlanRoster::new(&roster, crate::admission::BUILTIN_PLAN_FORMATS);
    assert_eq!(objects(&crate::mysql::read_mysql_fixture(&raw, PlanKind::Estimated, None, None).unwrap()), ["orders"]);
    assert_eq!(objects(&scoped.parse(&raw, None, |_, _| {}).unwrap()), ["orders"]);
    assert!(scoped.parse(&(raw + " "), None, |step, _| panic!("entered {step:?}")).is_err());
}
