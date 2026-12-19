use culprit_model::PlanRelationKind;

use super::OwnerPlan as Plan;
use crate::plan::test_support::parse;

fn indexed_scan(objects: &str) -> Plan {
    parse(&format!(r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT id FROM reporting.Revenue" StatementSubTreeCost="10"><QueryPlan><RelOp NodeId="0" PhysicalOp="Index Scan" LogicalOp="Index Scan" EstimateRows="10" EstimatedTotalSubtreeCost="10"><IndexScan>{objects}</IndexScan></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#)).unwrap()
}

#[test]
fn a_direct_view_index_establishes_an_indexed_view_across_round_trips() {
    for kind in ["ViewClustered", "ViewNonClustered"] {
        let plan = indexed_scan(&format!(
            r#"<Object Schema="[reporting]" Table="[Revenue]" Index="[ix_revenue]" IndexKind="{kind}"/>"#
        ));
        assert_eq!(plan.root.facts().relation_kind, Some(PlanRelationKind::IndexedView));
        let restored: Plan = serde_json::from_slice(&serde_json::to_vec(&plan).unwrap()).unwrap();
        assert_eq!(restored.root.facts().relation_kind, plan.root.facts().relation_kind);
    }
}

#[test]
fn ambiguous_or_indirect_index_evidence_leaves_the_relation_kind_unknown() {
    for objects in [
        r#"<Object Schema="[reporting]" Table="[Revenue]" Index="[ix_revenue]"/>"#,
        r#"<Object Schema="[reporting]" Table="[Revenue]" Index="[ix_revenue]" IndexKind="Clustered"/>"#,
        r#"<Object Schema="[reporting]" Table="[Revenue]" Index="[ix_revenue]" IndexKind="Future"/>"#,
        r#"<Object Table="[Revenue]" IndexKind="ViewClustered"/>"#,
        r#"<Object Index="[ix_revenue]" IndexKind="ViewClustered"/>"#,
        r#"<Object Table="[Revenue]" Index="[fixture_clustered]" IndexKind="ViewClustered"/><Object Table="[Revenue]" Index="[fixture_clustered]" IndexKind="ViewClustered"/>"#,
        r#"<Predicate><Object Table="[Revenue]" Index="[fixture_clustered]" IndexKind="ViewClustered"/></Predicate>"#,
    ] {
        assert_eq!(indexed_scan(objects).root.facts().relation_kind, None, "{objects}");
    }
}
