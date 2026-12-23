use culprit_check_kit::test_support::ScanFixture;
use culprit_model::{
    CheckId, FindingId, Fix, Metric, Severity,
    finding::{CatalogObjectRef, Category, Confidence, Finding, FindingFacts, QueryRef, Subject, SubjectKind},
};

use super::{
    super::{
        RefinePolicy::Indexes as Rule,
        RefinementInputs,
        test_support::{finding, queries, refine, snapshot, subject},
    },
    *,
};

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

/// A finding of `check` about the statements `ids`.
fn about(check: &str, key: &str, ids: &[&str]) -> Finding {
    let mut f = finding(check, key, Category::Queries, subject(SubjectKind::Table, "shop.orders"));
    f.queries = ids.iter().map(|id| QueryRef { id: (*id).into(), plan_node: None, note: None }).collect();
    f
}

fn observed_table(schema: &str, table: &str) -> CatalogObjectRef {
    CatalogObjectRef::Table { schema: schema.into(), table: table.into() }
}

#[test]
fn index_requests_and_scans_cannot_join_on_a_dotted_subject_label() {
    let s = snapshot();
    let id = &queries(&s)[0].id;
    let mut scan = about("filtered-scan", "scan", &[id]);
    scan.subject.name = "shop.eu.orders".into();
    scan.facts.index_keys = vec!["state".into()];
    scan.facts.catalog_refs = vec![observed_table("shop", "eu.orders")];
    let mut request = about("missing-index", "request", &[id]);
    request.subject = scan.subject.clone();
    request.facts.index_keys = scan.facts.index_keys.clone();
    let rule = Rule(Policy::MissingScan);
    for refs in [
        Vec::new(),
        vec![observed_table("shop.eu", "orders")],
        vec![observed_table("shop", "eu.orders"), observed_table("shop.eu", "orders")],
    ] {
        request.facts.catalog_refs = refs;
        let mut findings = vec![scan.clone(), request.clone()];
        assert!(refine(rule, &s, &mut findings).is_empty());
        assert_eq!(findings.len(), 2);
    }
    request.facts.catalog_refs = scan.facts.catalog_refs.clone();
    let mut findings = vec![scan, request];
    assert_eq!(refine(rule, &s, &mut findings).len(), 1);
    assert_eq!(findings.len(), 1);
}

#[test]
fn index_keys_are_not_parsed_from_ids_or_display_labels() {
    let s = snapshot();
    let id = &queries(&s)[0].id;
    let mut scan = about("filtered-scan", "shop.orders(unrelated)", &[id]);
    scan.facts.index_keys = vec!["state,code".into()];
    scan.facts.catalog_refs = vec![observed_table("shop", "orders")];
    let mut request = about("missing-index", "shop.orders(other)", &[id]);
    request.facts.index_keys = vec!["state,code".into()];
    request.facts.catalog_refs = scan.facts.catalog_refs.clone();
    let mut findings = vec![scan, request];
    let trace = refine(Rule(Policy::MissingScan), &s, &mut findings);
    assert_eq!(findings.len(), 1);
    assert!(matches!(&trace[0].outcome,RefinementOutcome::Absorbed {into} if **into==*findings[0].id));
}

#[test]
fn histogram_coverage_needs_an_actionable_leading_key() {
    let mut s = snapshot();
    let id = queries(&s)[0].id.clone();
    let mut histogram = about("missing-histogram", "shop.orders", &[&id]);
    histogram.facts.refine_role = Some(culprit_model::finding::FindingRole::MissingHistogram);
    histogram.facts.histogram_columns = vec!["state".into(), "region".into()];
    histogram.facts.catalog_refs = vec![observed_table("shop", "orders")];
    histogram.metrics = vec![Metric::text("Renamed column label", "unrelated")];
    let mut index = about("missing-index", "shop.orders(unrelated)", &[&id]);
    index.facts.catalog_refs = histogram.facts.catalog_refs.clone();
    index.fix = Some(Fix {
        summary: "Suggested index".into(),
        sql: Some(culprit_model::SuggestedSql::engine_statement(
            "CREATE INDEX ix_orders ON shop.orders (state, region)",
        )),
        cost: None,
    });
    index.facts.index_keys = vec!["state".into(), "region".into()];
    let mut findings = vec![histogram.clone(), index.clone()];
    let trace = refine(Rule(Policy::Histogram), &s, &mut findings);
    assert_eq!(findings.len(), 2, "the second key doesn't cover a standalone histogram");
    assert!(
        matches!(&trace[0].outcome,RefinementOutcome::ColumnsCovered {columns,..} if columns==&vec!["state".to_string()])
    );
    histogram.facts.histogram_columns = vec!["state".into()];
    for sql in [
        None,
        Some(culprit_model::SuggestedSql::engine_statement(
            "CREATE INDEX ix_orders ON shop.orders (state)\n/* filter */ WHERE state IS NOT NULL",
        )),
    ] {
        index.fix.as_mut().unwrap().sql = sql;
        let mut findings = vec![histogram.clone(), index.clone()];
        assert!(refine(Rule(Policy::Histogram), &s, &mut findings).is_empty());
        assert_eq!(findings.len(), 2);
    }
    index.fix.as_mut().unwrap().sql =
        Some(culprit_model::SuggestedSql::engine_statement("CREATE INDEX ix_orders ON shop.orders (state)"));
    for q in &mut s.workload.as_mut().unwrap().queries {
        q.mean_time_ms = 0.001;
        q.total_time_ms = 0.1;
    }
    s.workload.as_mut().unwrap().total_time_ms = 0.2;
    let mut findings = vec![histogram, index];
    assert!(
        refine(Rule(Policy::Histogram), &s, &mut findings).is_empty(),
        "a cheap candidate will not retain SQL to cover the histogram"
    );
}
