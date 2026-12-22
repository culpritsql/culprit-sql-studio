use culprit_check_kit::test_support::ScanFixture;
use culprit_model::{
    CheckId, FindingId, Severity,
    finding::{CatalogObjectRef, Category, Confidence, Finding, FindingFacts, QueryRef, Subject, SubjectKind},
};

use super::{super::RefinementInputs, *};

fn index_finding(check: &str, role: FindingRole, plan_nodes: [(&str, Option<u32>); 2]) -> Finding {
    let check = CheckId::parse(check).unwrap();
    Finding {
        id: FindingId::new(&check, "app.orders").unwrap(),
        check,
        category: Category::Indexes,
        severity: Severity::Medium,
        actionability: Default::default(),
        confidence: Confidence::High,
        title: String::new(),
        summary: String::new(),
        subject: Subject { kind: SubjectKind::Table, name: "app.orders".into() },
        impact: Default::default(),
        metrics: Vec::new(),
        queries: plan_nodes
            .into_iter()
            .map(|(id, plan_node)| QueryRef { id: id.into(), plan_node, note: None })
            .collect(),
        fix: None,
        verify: Vec::new(),
        verification_basis: Default::default(),
        caveats: Vec::new(),
        last_seen: None,
        inactive: false,
        facts: FindingFacts {
            refine_role: Some(role),
            index_keys: vec!["customer_id".into()],
            catalog_refs: vec![CatalogObjectRef::Table { schema: "app".into(), table: "orders".into() }],
            ..Default::default()
        },
    }
}

#[test]
fn an_index_finding_keeps_its_own_plan_node_and_takes_the_ones_it_lacks() {
    let fixture = ScanFixture::healthy().table("orders", |_| {}).admit();
    let inputs = RefinementInputs::default();
    let context = RefineContext::from_base(fixture.base(), fixture.engine().spec(), None, &inputs);
    let mut findings = vec![
        index_finding("missing-index", FindingRole::MissingIndex, [("kept", Some(1)), ("filled", None)]),
        index_finding("filtered-scan", FindingRole::FilteredScan, [("kept", Some(2)), ("filled", Some(3))]),
    ];

    let decisions = apply(Policy::MissingScan, &context, &mut findings);

    assert_eq!(decisions.len(), 1);
    let [finding] = findings.as_slice() else { panic!("the scan's finding is absorbed") };
    assert_eq!(finding.check.as_str(), "missing-index");
    let nodes: Vec<_> = finding.queries.iter().map(|query| (query.id.as_str(), query.plan_node)).collect();
    assert_eq!(nodes, [("kept", Some(1)), ("filled", Some(3))]);
}
