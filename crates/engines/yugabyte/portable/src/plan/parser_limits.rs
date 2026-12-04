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
fn yugabyte_value_checks_nesting_before_enriching_the_plan() {
    verify_depth_under_small_stack(json!({"Plan": {"Node Type": "Result", "Total Cost": 1}}), |value| {
        super::from_value(value, PlanKind::Estimated, None, None).map(|_| ())
    });
}
