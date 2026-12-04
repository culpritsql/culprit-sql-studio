use culprit_core::engines::ids;

use super::*;
use culprit_core::telemetry::MssqlIndexParentKind;
#[test]
fn original_view_kind_withholds_table_index_advice_but_keeps_raw_work() {
    let scan = filtered_scan(1, "Clustered Index Scan", "reporting.Revenue", "customer_id = 42");
    let mut original = plan(ids::MSSQL, scan);
    original.kind = PlanKind::Actual;
    assert!(insights_in(crate::fixture_plan_input(&original)).iter().any(|item| item.rule == "scan-filter"));
    original.root.facts_mut().mssql_index_parent_kind = Some(MssqlIndexParentKind::IndexedView);
    assert!(!insights_in(crate::fixture_plan_input(&original)).iter().any(|item| item.area == InsightArea::Index));
    assert_eq!(original.root.rows_read, Some(100_000.0));
    assert_eq!(original.root.act_rows, Some(10.0));
    let restored: Plan = serde_json::from_slice(&serde_json::to_vec(&original).unwrap()).unwrap();
    assert!(!insights_in(crate::fixture_plan_input(&restored)).iter().any(|item| item.area == InsightArea::Index));
    original.engine = ids::POSTGRES;
    assert!(
        insights_in(crate::fixture_plan_input(&original)).iter().any(|item| item.rule == "scan-filter"),
        "vendor facts cannot alter other-provider advice"
    );
}
#[test]
fn another_original_schema_or_join_branch_cannot_lend_the_view_kind_to_a_table() {
    let table = filtered_scan(1, "Clustered Index Scan", "dbo.Revenue", "customer_id = 42");
    let mut view = filtered_scan(2, "Clustered Index Scan", "reporting.Revenue", "customer_id = 42");
    view.facts_mut().mssql_index_parent_kind = Some(MssqlIndexParentKind::IndexedView);
    let mut join = node(0, "Nested Loops", NodeKind::Join);
    join.children = vec![table, view];
    let mut original = plan(ids::MSSQL, join);
    original.kind = PlanKind::Actual;
    let found = insights_in(crate::fixture_plan_input(&original));
    assert!(found.iter().any(|item| item.rule == "scan-filter" && item.nodes.first() == Some(&1)));
    assert!(!found.iter().any(|item| item.rule == "scan-filter" && item.nodes.first() == Some(&2)));
    original.index_hints.push(culprit_core::PlanIndexHint {
        table: "dbo.Revenue".into(),
        equality: vec!["customer_id".into()],
        inequality: vec![],
        include: vec![],
        impact_pct: 90.0,
    });
    let found = insights_in(crate::fixture_plan_input(&original));
    let hint =
        found.iter().find(|item| item.rule == "missing-index-hint").expect("the table request remains independent");
    assert_eq!(hint.nodes, vec![1]);
    assert_eq!(hint.index_hint.as_ref().unwrap().table, "dbo.Revenue");
}

#[test]
fn an_objectless_spool_keeps_its_actual_original_subject_without_borrowing_a_sibling_view() {
    let table = filtered_scan(1, "Clustered Index Scan", "dbo.Orders", "customer_id = 42");
    let mut view = filtered_scan(2, "Clustered Index Scan", "reporting.Revenue", "customer_id = 42");
    view.facts_mut().mssql_index_parent_kind = Some(MssqlIndexParentKind::IndexedView);
    let mut input = node(3, "Nested Loops", NodeKind::Join);
    input.children = vec![table.clone(), view.clone()];
    let mut spool = node(0, "Index Spool", NodeKind::Spool);
    spool.detail = Some("Eager Spool".into());
    spool.facts_mut().index_spool = Some(culprit_core::plan_facts::PlanIndexSpool::Eager);
    spool.seek_predicate = Some("customer_id = 42".into());
    spool.children = vec![input];
    let original = plan(ids::MSSQL, spool);
    assert!(insights_in(crate::fixture_plan_input(&original)).iter().any(|item| item.rule == "eager-spool"));
    let mut other = original.clone();
    other.root.children[0].children = vec![view, table];
    assert!(
        !insights_in(crate::fixture_plan_input(&other)).iter().any(|item| item.rule == "eager-spool"),
        "the actual selected view subject gets no table-index DDL; unrelated table input is not a replacement owner"
    );
}
