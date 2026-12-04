use culprit_core::engines::ids;

use super::*;
#[test]
fn original_view_kind_withholds_table_index_advice_but_keeps_raw_work() {
    let scan = filtered_scan(1, "Clustered Index Scan", "reporting.Revenue", "customer_id = 42");
    let mut original = plan(ids::MSSQL, scan);
    crate::plan_fixture::edit(&mut original, |original| original.kind = PlanKind::Actual);
    assert!(
        insights_in(crate::fixture_plan_input(&original))
            .iter()
            .any(|item| item.rule == PortablePlanRule::ScanFilter.id())
    );
    crate::plan_fixture::edit(&mut original, |original| {
        original.root.facts_mut().relation_kind = Some(culprit_core::plan::PlanRelationKind::IndexedView)
    });
    assert!(!insights_in(crate::fixture_plan_input(&original)).iter().any(|item| item.area == InsightArea::Index));
    assert_eq!(original.root.rows_read, Some(100_000.0));
    assert_eq!(original.root.act_rows, Some(10.0));
    let restored: Plan = serde_json::from_slice(&serde_json::to_vec(&original).unwrap()).unwrap();
    assert!(!insights_in(crate::fixture_plan_input(&restored)).iter().any(|item| item.area == InsightArea::Index));
    crate::plan_fixture::edit(&mut original, |original| original.engine = ids::POSTGRES);
    assert!(
        insights_in(crate::fixture_plan_input(&original))
            .iter()
            .any(|item| item.rule == PortablePlanRule::ScanFilter.id()),
        "vendor facts cannot alter other-provider advice"
    );
}
#[test]
fn another_original_schema_or_join_branch_cannot_lend_the_view_kind_to_a_table() {
    let table = filtered_scan(1, "Clustered Index Scan", "dbo.Revenue", "customer_id = 42");
    let mut view = filtered_scan(2, "Clustered Index Scan", "reporting.Revenue", "customer_id = 42");
    view.facts_mut().relation_kind = Some(culprit_core::plan::PlanRelationKind::IndexedView);
    let mut join = node(0, "Nested Loops", NodeKind::Join);
    join.children = vec![table, view];
    let mut original = plan(ids::MSSQL, join);
    crate::plan_fixture::edit(&mut original, |original| original.kind = PlanKind::Actual);
    let found = insights_in(crate::fixture_plan_input(&original));
    assert!(found.iter().any(|item| item.rule == PortablePlanRule::ScanFilter.id() && item.nodes.first() == Some(&1)));
    assert!(!found.iter().any(|item| item.rule == PortablePlanRule::ScanFilter.id() && item.nodes.first() == Some(&2)));
    crate::plan_fixture::edit(&mut original, |original| {
        original.index_hints.push(culprit_core::PlanIndexHint {
            target: crate::plan_fixture::relation("dbo.Revenue"),
            equality: vec![culprit_core::SqlIdent::new("customer_id").unwrap()],
            inequality: vec![],
            include: vec![],
            impact_pct: 90.0,
        })
    });
    let found = insights_in(crate::fixture_plan_input(&original));
    let hint = found
        .iter()
        .find(|item| item.rule == MssqlPlanRule::MissingIndexHint.id())
        .expect("the table request remains independent");
    assert_eq!(hint.nodes, vec![1]);
    assert_eq!(hint.index_hint.as_ref().unwrap().target, crate::plan_fixture::relation("dbo.Revenue"));
}

#[test]
fn an_objectless_spool_keeps_its_actual_original_subject_without_borrowing_a_sibling_view() {
    let table = filtered_scan(1, "Clustered Index Scan", "dbo.Orders", "customer_id = 42");
    let mut view = filtered_scan(2, "Clustered Index Scan", "reporting.Revenue", "customer_id = 42");
    view.facts_mut().relation_kind = Some(culprit_core::plan::PlanRelationKind::IndexedView);
    let mut input = node(3, "Nested Loops", NodeKind::Join);
    input.children = vec![table.clone(), view.clone()];
    let mut spool = node(0, "Index Spool", NodeKind::Spool);
    spool.detail = Some("Eager Spool".into());
    spool.facts_mut().index_spool = Some(culprit_core::plan_facts::PlanIndexSpool::Eager);
    spool.seek_predicate = Some("customer_id = 42".into());
    spool.children = vec![input];
    let original = plan(ids::MSSQL, spool);
    assert!(
        insights_in(crate::fixture_plan_input(&original))
            .iter()
            .any(|item| item.rule == MssqlPlanRule::EagerSpool.id())
    );
    let mut other = original.clone();
    crate::plan_fixture::edit(&mut other, |other| other.root.children[0].children = vec![view, table]);
    assert!(
        !insights_in(crate::fixture_plan_input(&other)).iter().any(|item| item.rule == MssqlPlanRule::EagerSpool.id()),
        "the actual selected view subject gets no table-index DDL; unrelated table input is not a replacement owner"
    );
}
