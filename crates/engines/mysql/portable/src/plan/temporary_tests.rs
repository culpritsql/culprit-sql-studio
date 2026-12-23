//! Native plan facts stay independent of display text, statement counters and storage-placement assumptions.
use super::json::read_mysql_fixture;
use culprit_model::PlanTemporaryTableUse;
use culprit_model::plan::{PlanKind, PlanNode, PlanWarning, PortablePlan};
use serde_json::{Value, json};

fn mysql_wrapper(wrapper: &str, temporary: Value, filesort: Value) -> PortablePlan {
    let plan = json!({"query_block": {(wrapper): {
        "using_temporary_table": temporary,
        "using_filesort": filesort,
        "table": {"table_name":"orders", "access_type":"ALL", "rows_examined_per_scan":100000,
            "rows_produced_per_join":100000, "cost_info":{"read_cost":"50", "eval_cost":"50"}}
    }}});
    read_mysql_fixture(&plan.to_string(), PlanKind::Estimated, None, Some("shop")).unwrap()
}

pub(super) fn insights(plan: &PortablePlan) -> Vec<culprit_model::plan::PlanInsight> {
    use culprit_model::plan::{ContributionInput, PlanViewContext};
    let mut plan = plan.clone();
    plan.compute_self_costs();
    let context = PlanViewContext { measurement: None, runs: None, insights: None };
    let input = ContributionInput { plan: &plan, policy: &crate::PLAN_POLICY, context: &context };
    let mut out = Vec::new();
    (super::PLAN_HOOKS.unwrap().insights)(input, None, &mut out).unwrap();
    out
}

fn root_operation(plan: &PortablePlan) -> &PlanNode {
    let [operation] = plan.root.children.as_slice() else { panic!("one native operation in this query block") };
    operation
}

#[test]
fn mysql_native_wrappers_identify_temporary_purpose_without_sql_or_filesort_inference() {
    for (wrapper, expected) in [
        ("grouping_operation", PlanTemporaryTableUse::Grouping),
        ("duplicates_removal", PlanTemporaryTableUse::DuplicateRemoval),
        ("ordering_operation", PlanTemporaryTableUse::Ordering),
        ("buffer_result", PlanTemporaryTableUse::Unknown),
    ] {
        let plan = mysql_wrapper(wrapper, json!(true), json!(false));
        assert_eq!(root_operation(&plan).facts().temporary_table, Some(expected));
        assert_eq!(root_operation(&plan).facts().filesort, Some(false));
        assert!(!plan.has_warning(PlanWarning::Spill));
        assert!(plan.statement.is_none());
    }
}

#[test]
fn false_missing_and_malformed_native_flags_do_not_become_positive_temporary_or_sort_evidence() {
    for (temporary, filesort, expected_sort) in [
        (json!(false), json!(true), Some(true)),
        (Value::Null, Value::Null, None),
        (json!("true"), json!("true"), None),
    ] {
        let plan = mysql_wrapper("grouping_operation", temporary, filesort);
        assert_eq!(root_operation(&plan).facts().temporary_table, None);
        assert_eq!(root_operation(&plan).facts().filesort, expected_sort);
        assert!(!plan.has_warning(PlanWarning::Spill));
    }
    let plan = read_mysql_fixture(r#"{"query_block":{"grouping_operation":{"table":{"table_name":"orders","access_type":"ALL","rows_examined_per_scan":100000,"rows_produced_per_join":100000}}}}"#,
        PlanKind::Estimated, None, Some("shop")).unwrap();
    assert!(root_operation(&plan).facts().temporary_table.is_none());
    assert!(root_operation(&plan).facts().filesort.is_none());
}

#[test]
fn materialized_subquery_and_union_are_not_grouping_and_do_not_create_standalone_warnings() {
    let subquery = r#"{"query_block":{"table":{"table_name":"<derived2>","access_type":"ALL",
        "rows_examined_per_scan":100000,"rows_produced_per_join":100000,
        "materialized_from_subquery":{"using_temporary_table":true,"query_block":{"table":{
            "table_name":"orders","access_type":"ALL","rows_examined_per_scan":100000,"rows_produced_per_join":100000}}}}}}"#;
    let plan = read_mysql_fixture(subquery, PlanKind::Estimated, None, Some("shop")).unwrap();
    assert_eq!(root_operation(&plan).facts().temporary_table, Some(PlanTemporaryTableUse::Materialization));
    assert!(root_operation(&plan).children[0].facts().temporary_table.is_none());
    let union = r#"{"query_block":{"union_result":{"using_temporary_table":true,"query_specifications":[
        {"query_block":{"table":{"table_name":"orders","access_type":"ALL","rows_examined_per_scan":100000,"rows_produced_per_join":100000}}}]}}}"#;
    let plan = read_mysql_fixture(union, PlanKind::Estimated, None, Some("shop")).unwrap();
    assert_eq!(root_operation(&plan).facts().temporary_table, Some(PlanTemporaryTableUse::Materialization));
    assert!(!plan.has_warning(PlanWarning::Spill));
    assert!(insights(&plan).iter().all(|insight| insight.rule.as_str() != "temp-table-sort"));
}

#[test]
fn maria_temporary_wrapper_stays_unknown_even_when_the_statement_has_a_group_by() {
    let json = r#"{"query_block":{"select_id":1,"filesort":{"sort_key":"orders.category","temporary_table":{
        "table":{"table_name":"orders","access_type":"ALL","rows":100000,"filtered":100}}}}}"#;
    let plan = read_mysql_fixture(
        json,
        PlanKind::Estimated,
        Some("SELECT category,COUNT(*) FROM orders GROUP BY category"),
        Some("shop"),
    )
    .unwrap();
    assert_eq!(root_operation(&plan).facts().filesort, Some(true));
    assert_eq!(root_operation(&plan).children[0].facts().temporary_table, Some(PlanTemporaryTableUse::Unknown));
    assert!(root_operation(&plan).children[0].facts().filesort.is_none());
    assert!(!plan.has_warning(PlanWarning::Spill));
    let advice = insights(&plan);
    let insight = advice.iter().find(|insight| insight.rule.as_str() == "temp-table-sort").unwrap();
    assert!(!insight.title.starts_with("Groups"));
}

#[test]
fn maria_materialization_does_not_overwrite_its_inner_temporary_wrapper_or_measured_sort_passes() {
    let json = r#"{"query_block":{"select_id":1,"table":{"table_name":"<derived2>","access_type":"ALL",
        "rows":100000,"filtered":100,"materialized":{"query_block":{"select_id":2,"filesort":{
            "sort_key":"orders.category","r_sort_passes":3,"temporary_table":{"table":{
                "table_name":"orders","access_type":"ALL","rows":100000,"filtered":100}}}}}}}}"#;
    let plan = read_mysql_fixture(json, PlanKind::Actual, None, Some("shop")).unwrap();
    assert_eq!(root_operation(&plan).facts().temporary_table, Some(PlanTemporaryTableUse::Materialization));
    let sorting = &root_operation(&plan).children[0].children[0];
    assert_eq!(sorting.facts().filesort, Some(true));
    assert_eq!(sorting.facts().sort_merge_passes, Some(3));
    assert_eq!(sorting.children[0].facts().temporary_table, Some(PlanTemporaryTableUse::Unknown));
    assert!(sorting.warnings.contains(&PlanWarning::Spill));
    assert_eq!(sorting.children[0].facts().sort_merge_passes, None);
}

#[test]
fn mysql_tree_native_operators_keep_temporary_use_separate_from_sorting_and_disk_measurements() {
    for (operator, purpose) in [
        ("Aggregate using temporary table", PlanTemporaryTableUse::Grouping),
        ("Temporary table with deduplication", PlanTemporaryTableUse::DuplicateRemoval),
        ("Materialize", PlanTemporaryTableUse::Materialization),
    ] {
        let text = format!(
            "-> {operator}  (actual time=0.1..0.2 rows=100000 loops=1)\n    -> Table scan on orders  (cost=100 rows=100000) (actual time=0.0..0.1 rows=100000 loops=1)"
        );
        let plan = super::tree::parse(&text, None, Some("shop")).unwrap();
        assert_eq!(plan.root.facts().temporary_table, Some(purpose));
        assert!(plan.root.facts().filesort.is_none());
        assert!(!plan.has_warning(PlanWarning::Spill));
    }
    let text = "-> Sort: orders.category  (cost=100 rows=100000) (actual time=0.1..0.2 rows=100000 loops=1)\n    -> Materialize  (actual time=0.0..0.1 rows=100000 loops=1)";
    let plan = super::tree::parse(text, None, Some("shop")).unwrap();
    assert_eq!(plan.root.facts().filesort, Some(true));
    assert!(plan.root.facts().temporary_table.is_none());
    assert_eq!(plan.root.children[0].facts().temporary_table, Some(PlanTemporaryTableUse::Materialization));
    assert!(plan.root.facts().sort_on_disk.is_none());
    assert!(!plan.has_warning(PlanWarning::Spill));
}

#[test]
fn a_tree_step_without_rows_has_an_unknown_estimate() {
    let text = "-> Table scan on <temporary>  (actual time=1.1..1.9 rows=5000 loops=1)\n    \
                -> Aggregate using temporary table  (actual time=1.1..1.1 rows=5000 loops=1)\n        \
                -> Table scan on o  (cost=50.2 rows=4972) (actual time=0.1..0.9 rows=5000 loops=1)\n";
    let plan = super::tree::parse(text, None, Some("shop")).unwrap();
    let steps = plan.nodes();
    assert_eq!(steps.iter().map(|n| n.facts().estimated_rows_unavailable).collect::<Vec<_>>(), [true, true, false]);
    assert_eq!(plan.root.misestimate(), None);
}
