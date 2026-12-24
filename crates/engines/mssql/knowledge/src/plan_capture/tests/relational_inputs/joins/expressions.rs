use crate::plan_capture::fixture::{completed_counts, counted, insights, parse};
use culprit_model::plan::facts::RelationalInputKind as Kind;
use culprit_model::t;

const COUNTED: &str = "SELECT COUNT_BIG(*) FROM @Rows r WHERE (r.id > 9264)";

#[test]
fn a_native_count_aggregate_preserves_qualified_consumed_filtered_and_final_output_populations() {
    let read = crate::plan_capture::fixture::test_read_context("app");
    let plan = parse(COUNTED, &counted(COUNTED), Some(&read));
    let input = &plan.root.children[0];
    assert_eq!(input.facts().relational_input.unwrap().qualified_kind(), Kind::TableValuedParameter);
    assert_eq!(input.facts().access_rows.unwrap().actual_total, Some(20000.0));
    assert_eq!(input.act_rows, Some(10000.0));
    assert_eq!(plan.root.act_rows, Some(1.0));
    assert_eq!(plan.root.facts().serial_execution_count.as_deref(), Some("1"));
    let observed = insights(&plan);
    let concern = observed.iter().find(|insight| insight.rule.as_str() == "misestimate").unwrap();
    assert!(concern.detail.contains(&completed_counts()));
    assert!(concern.detail.contains(&t!("insight.relational_input.root_output", actual = "1")));
    assert!(concern.fix_sql.is_none());
    assert!(!concern.fix.contains("UPDATE STATISTICS"));
}

#[test]
fn reported_runtime_rows_and_a_completed_scan_do_not_supply_missing_serial_ancestor_proof() {
    let read = crate::plan_capture::fixture::test_read_context("app");
    for xml in [
        counted(COUNTED).replacen("Parallel=\"0\"", "Parallel=\"1\"", 1),
        counted(COUNTED).replacen("Parallel=\"0\"", "", 1),
        counted(COUNTED).replacen("Thread=\"0\"", "Thread=\"1\"", 1),
    ] {
        let plan = parse(COUNTED, &xml, Some(&read));
        assert!(plan.root.facts().serial_execution_count.is_none());
        assert_eq!(plan.root.act_executions, Some(1.0));
        let input = &plan.root.children[0];
        assert!(input.facts().scan_completion.as_ref().unwrap().is_single_completed_serial_scan());
        assert_eq!(input.facts().relational_input.unwrap().qualified_kind(), Kind::TableValuedParameter);
        let observed = insights(&plan);
        let concern = observed.iter().find(|insight| insight.rule.as_str() == "misestimate").unwrap();
        assert!(!concern.detail.contains(&completed_counts()));
        assert!(concern.detail.contains(&t!(
            "insight.relational_input.access_counts",
            estimated = "100",
            actual = "20K"
        )));
    }
}

#[test]
fn count_expressions_do_not_repair_unknown_function_scope_or_a_changed_native_statement() {
    let read = crate::plan_capture::fixture::test_read_context("app");
    for (requested, observed) in [
        (COUNTED, COUNTED.replace("COUNT_BIG(*)", "dbo.hidden(r.id)")),
        (COUNTED, COUNTED.replace("r.id", "r.other_id")),
        ("SELECT SUM(dbo.hidden(r.id)) FROM @Rows r", "SELECT SUM(dbo.hidden(r.id)) FROM @Rows r".into()),
        ("SELECT COUNT_BIG(*) FROM (SELECT * FROM @Rows) r", "SELECT COUNT_BIG(*) FROM (SELECT * FROM @Rows) r".into()),
    ] {
        let plan = parse(requested, &counted(&observed), Some(&read));
        assert_eq!(plan.root.children[0].facts().relational_input.unwrap().qualified_kind(), Kind::Unknown);
        assert!(insights(&plan).iter().all(|insight| !insight.detail.contains(&completed_counts())));
    }
}
