use culprit_model::{Result, plan::PlanKind};
use serde_json::{Value, json};

fn verify_depth_under_small_stack(mut plan: Value, read: fn(&Value) -> Result<()>) {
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
fn mariadb_value_checks_nesting_before_looking_for_runtime_members() {
    verify_depth_under_small_stack(
        json!({"query_block": {"table": {"table_name": "orders", "access_type": "ALL", "rows": 1}}}),
        |value| super::plan_maria::read_mariadb_fixture(value, "", PlanKind::Estimated, None, None).map(|_| ()),
    );
}

#[test]
fn mariadb_programmatic_values_have_a_work_limit_even_without_deep_nesting() {
    use super::is_mariadb;
    let mut value = json!({"query_block": {"table": {"table_name": "orders", "access_type": "ALL", "rows": 1}}});
    // Root, query block, table, three scalar fields and the extra array are seven visits.
    value["extra"] = Value::Array(vec![Value::Null; 1_048_576 - 7]);
    assert!(is_mariadb(&value));
    assert!(super::plan_maria::read_mariadb_fixture(&value, "", PlanKind::Estimated, None, None).is_ok());
    value["private-plan-sample"] = true.into();
    assert!(!is_mariadb(&value));
    let error = super::plan_maria::read_mariadb_fixture(&value, "", PlanKind::Estimated, None, None).unwrap_err();
    assert_eq!(error.message, culprit_model::t!("plans.parse.data"));
    assert!(!serde_json::to_string(&error).unwrap().contains("private-plan-sample"));
}

#[test]
fn mariadb_detector_bounds_a_programmatic_depth_on_a_small_stack() {
    use super::is_mariadb;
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

#[test]
fn normalizer_preserves_the_terminal_scalar_at_its_bound() {
    let leaf = r#"{"table":null,"block-nl-join":null}"#;
    let build = |depth: usize| {
        let branch = (1..depth).fold(leaf.to_string(), |body, _| format!(r#"{{"table":{body},"block-nl-join":null}}"#));
        format!(
            r#"{{"query_block":{{"table":{{"table_name":"orders","access_type":"ALL","rows":1}}}},"table":{branch},"block-nl-join":null}}"#
        )
    };
    let now = build(126);
    let normalized = super::json_members::parse(&now).unwrap();
    let mut cursor = &normalized;
    for _ in 0..127 {
        cursor = cursor.get("nested_loop").unwrap().as_array().unwrap()[0].get("table").unwrap();
    }
    assert!(cursor.is_null(), "three containers for each of the 127 raw objects");
    super::shape::value_depth::require_normalized_mariadb_depth(&normalized).unwrap();
    assert!(super::shape::value_depth::require_normalized_mariadb_depth(&Value::Array(vec![normalized])).is_err());
    assert!(super::json_members::parse(&build(127)).is_err());
}
