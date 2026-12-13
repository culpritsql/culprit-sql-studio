use culprit_model::PortablePlanRule;
use culprit_model::plan::{NodeKind, PlanKind, PortablePlan};
use culprit_mssql_portable::plan::MssqlPlanRule;
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_portable_roster::engine_ids as ids;

use super::*;

fn owner_insights(plan: &Plan) -> Vec<culprit_model::plan::PlanInsight> {
    let view = crate::fixture_admission::admit_plan(plan);
    let input = culprit_core::analysis::plan_presentation::PlanInput::from_view(view);
    culprit_core::analysis::plan_presentation::insights_in(input).unwrap().items
}

fn edit(plan: &mut Plan, update: impl FnOnce(&mut PortablePlan)) {
    plan.edit_portable(|plan| {
        update(plan);
        Ok(())
    })
    .unwrap();
}
#[test]
fn original_view_kind_withholds_table_index_advice_but_keeps_raw_work() {
    let scan = filtered_scan(1, "Clustered Index Scan", "reporting.Revenue", "customer_id = 42");
    let mut original = plan(ids::MSSQL, scan);
    edit(&mut original, |original| original.kind = PlanKind::Actual);
    assert!(owner_insights(&original).iter().any(|item| item.rule == PortablePlanRule::ScanFilter.id()));
    edit(&mut original, |original| {
        original.root.facts_mut().relation_kind = Some(culprit_model::PlanRelationKind::IndexedView)
    });
    assert!(!owner_insights(&original).iter().any(|item| item.area == InsightArea::Index));
    assert_eq!(original.root.rows_read, Some(100_000.0));
    assert_eq!(original.root.act_rows, Some(10.0));
    let restored: Plan = serde_json::from_slice(&serde_json::to_vec(&original).unwrap()).unwrap();
    assert!(!owner_insights(&restored).iter().any(|item| item.area == InsightArea::Index));
    let mut postgres = crate::fixture_admission::plan_with_owner(&restored, ids::POSTGRES);
    assert!(!owner_insights(&postgres).iter().any(|item| item.area == InsightArea::Index));
    edit(&mut postgres, |plan| plan.root.facts_mut().relation_kind = None);
    assert!(owner_insights(&postgres).iter().any(|item| item.rule == PortablePlanRule::ScanFilter.id()));
}
#[test]
fn another_original_schema_or_join_branch_cannot_lend_the_view_kind_to_a_table() {
    let table = filtered_scan(1, "Clustered Index Scan", "dbo.Revenue", "customer_id = 42");
    let mut view = filtered_scan(2, "Clustered Index Scan", "reporting.Revenue", "customer_id = 42");
    view.facts_mut().relation_kind = Some(culprit_model::PlanRelationKind::IndexedView);
    let mut join = node(0, "Nested Loops", NodeKind::Join);
    join.children = vec![table, view];
    let mut original = plan(ids::MSSQL, join);
    edit(&mut original, |original| original.kind = PlanKind::Actual);
    let found = owner_insights(&original);
    assert!(found.iter().any(|item| item.rule == PortablePlanRule::ScanFilter.id() && item.nodes.first() == Some(&1)));
    assert!(!found.iter().any(|item| item.rule == PortablePlanRule::ScanFilter.id() && item.nodes.first() == Some(&2)));
    edit(&mut original, |original| {
        original.index_hints.push(culprit_model::plan::PlanIndexHint {
            target: Some(relation("dbo", "Revenue")),
            equality: vec![culprit_model::SqlIdent::new("customer_id").unwrap()],
            inequality: vec![],
            include: vec![],
            impact_pct: 90.0,
        })
    });
    let found = owner_insights(&original);
    let hint = found
        .iter()
        .find(|item| item.rule == MssqlPlanRule::MissingIndexHint.id())
        .expect("the table request remains independent");
    assert_eq!(hint.nodes, vec![1]);
    assert_eq!(hint.index_hint.as_ref().unwrap().target, Some(relation("dbo", "Revenue")));
}

#[test]
fn an_objectless_spool_keeps_its_actual_original_subject_without_borrowing_a_sibling_view() {
    let table = filtered_scan(1, "Clustered Index Scan", "dbo.Orders", "customer_id = 42");
    let mut view = filtered_scan(2, "Clustered Index Scan", "reporting.Revenue", "customer_id = 42");
    view.facts_mut().relation_kind = Some(culprit_model::PlanRelationKind::IndexedView);
    let mut input = node(3, "Nested Loops", NodeKind::Join);
    input.children = vec![table.clone(), view.clone()];
    let mut spool = node(0, "Index Spool", NodeKind::Spool);
    spool.detail = Some("Eager Spool".into());
    spool.facts_mut().index_spool = Some(culprit_model::plan::facts::PlanIndexSpool::Eager);
    spool.seek_predicate = Some("customer_id = 42".into());
    spool.children = vec![input];
    let original = plan(ids::MSSQL, spool);
    assert!(owner_insights(&original).iter().any(|item| item.rule == MssqlPlanRule::EagerSpool.id()));
    let mut other = original.clone();
    let mut root = other.root.clone();
    root.children[0].children = vec![view, table];
    let ids = other.nodes().into_iter().map(|node| (node.id, node.id)).collect();
    other.replace_tree(root, &ids).unwrap();
    assert!(
        !owner_insights(&other).iter().any(|item| item.rule == MssqlPlanRule::EagerSpool.id()),
        "the actual selected view subject gets no table-index DDL; unrelated table input is not a replacement owner"
    );
}
