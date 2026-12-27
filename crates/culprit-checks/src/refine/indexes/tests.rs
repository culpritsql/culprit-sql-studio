use culprit_check_kit::test_support::ScanFixture;
use culprit_model::{
    CheckId, FindingId, Fix, Metric, PlanRelationName, Severity, SqlIdent,
    catalog::TableStat,
    finding::{CatalogObjectRef, Category, Confidence, Finding, FindingFacts, QueryRef, Subject, SubjectKind},
    plan::{PlanAutomaticIndex, PlanIndexHint, PortablePlan},
};

use super::{
    super::{
        RefinePolicy::Indexes as Rule,
        RefinementInputs,
        test_support::{finding, plan, queries, refine, snapshot, subject},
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

/// A finding about `shop.orders` with the index keys `keys`.
fn keyed(check: &str, key: &str, ids: &[&str], keys: &[&str]) -> Finding {
    let mut found = about(check, key, ids);
    found.facts.index_keys = keys.iter().map(|key| (*key).into()).collect();
    found.facts.catalog_refs = vec![observed_table("shop", "orders")];
    found
}

fn relation(table: &str) -> PlanRelationName {
    PlanRelationName {
        catalog: None,
        schema: Some(SqlIdent::new("shop").unwrap()),
        relation: SqlIdent::new(table).unwrap(),
    }
}

/// The request must still be in every plan the finding stands on, and the other finding must be about its table and
/// lead with its first key.
#[test]
fn a_plans_index_request_joins_the_finding_for_its_table_and_key() {
    let hinted = |table: &str, equality: &[&str], inequality: &[&str]| {
        let names = |keys: &[&str]| keys.iter().map(|key| SqlIdent::new(*key).unwrap()).collect();
        let mut hinted = plan(table, |_| ());
        hinted.index_hints = vec![PlanIndexHint {
            target: Some(relation(table)),
            equality: names(equality),
            inequality: names(inequality),
            include: Vec::new(),
            impact_pct: 90.0,
        }];
        hinted
    };
    let joined = |plans: [Option<PortablePlan>; 2], change: fn(&mut Finding, &mut Finding)| {
        let mut s = snapshot();
        s.tables.push(TableStat { name: "items".into(), ..s.tables[0].clone() });
        for (query, plan) in s.workload.as_mut().unwrap().queries.iter_mut().zip(plans) {
            query.plan = plan;
        }
        let ids: Vec<_> = queries(&s).iter().map(|query| query.id.as_str()).collect();
        let mut request = keyed("plan-insights", "request", &ids, &["state", "day"]);
        request.facts.cause = Some(FindingCause::IndexRequest);
        let mut index = keyed("missing-index", "index", &[], &["STATE"]);
        change(&mut request, &mut index);
        let mut findings = vec![request, index];
        let trace = refine(Rule(Policy::PlanRequest), &s, &mut findings);
        assert_eq!(trace.len(), 2 - findings.len());
        findings.len() == 1
    };
    let asked = || Some(hinted("orders", &["state"], &["day"]));
    let unchanged = |_: &mut Finding, _: &mut Finding| ();
    assert!(joined([asked(), asked()], unchanged));
    assert!(!joined([asked(), None], unchanged), "one plan isn't there to say so");
    assert!(!joined([asked(), Some(hinted("orders", &["state"], &[]))], unchanged));
    assert!(!joined([asked(), Some(hinted("items", &["state"], &["day"]))], unchanged));
    assert!(!joined([asked(), asked()], |request, _| request.queries.clear()));
    assert!(!joined([asked(), asked()], |request, _| request.facts.cause = None));
    assert!(!joined([asked(), asked()], |_, index| index.facts.index_keys = vec!["day".into()]));
    assert!(!joined([asked(), asked()], |_, index| {
        index.subject.name = "shop.items".into();
        index.facts.catalog_refs = vec![observed_table("shop", "items")];
    }));
}

/// A foreign key of this table, as its finding names it.
fn foreign_key(table: &str) -> Vec<CatalogObjectRef> {
    let key = CatalogObjectRef::ForeignKey { schema: "shop".into(), table: table.into(), name: "to_customer".into() };
    vec![observed_table("shop", table), key]
}

/// An index the engine builds on every run stands for the foreign key whose columns it leads with.
#[test]
fn an_automatic_index_joins_the_foreign_key_it_serves() {
    let joined = |built: &[&str], change: fn(&mut Finding, &mut Finding)| {
        let mut s = snapshot();
        s.tables.push(TableStat { name: "items".into(), ..s.tables[0].clone() });
        let mut automatic = plan("orders", |node| {
            node.facts_mut().automatic_index = Some(PlanAutomaticIndex {
                columns: built.iter().map(|column| (*column).into()).collect(),
                on_catalog_table: Some(true),
            });
        });
        automatic.root.names.relation = Some(relation("orders"));
        let node = automatic.root.id;
        s.workload.as_mut().unwrap().queries[0].plan = Some(automatic);
        let id = queries(&s)[0].id.clone();
        let mut group = keyed("plan-insights", "automatic", &[&id], &[]);
        group.facts.cause = Some(FindingCause::AutomaticIndex);
        group.queries[0].plan_node = Some(node);
        let mut key = keyed("unindexed-fk", "key", &[], &["customer", "day"]);
        key.facts.catalog_refs = foreign_key("orders");
        change(&mut group, &mut key);
        let mut findings = vec![group, key];
        let trace = refine(Rule(Policy::AutomaticForeignKey), &s, &mut findings);
        assert_eq!(trace.len(), 2 - findings.len());
        findings.len() == 1
    };
    let unchanged = |_: &mut Finding, _: &mut Finding| ();
    assert!(joined(&["CUSTOMER", "day"], unchanged));
    assert!(joined(&["customer", "day", "state"], unchanged));
    assert!(!joined(&["customer"], unchanged), "it lacks the second column");
    assert!(!joined(&["customer", "state"], unchanged));
    assert!(!joined(&["customer", "day"], |group, _| group.queries[0].plan_node = Some(99)));
    assert!(!joined(&["customer", "day"], |group, _| group.facts.cause = None));
    assert!(!joined(&["customer", "day"], |_, key| key.facts.refine_role = Some(FindingRole::MissingIndex)));
    assert!(!joined(&["customer", "day"], |_, key| key.facts.index_keys.clear()));
    assert!(!joined(&["customer", "day"], |_, key| {
        key.subject.name = "shop.items".into();
        key.facts.catalog_refs = foreign_key("items");
    }));
}

#[test]
fn partial_histogram_coverage_records_its_caveat_and_survives_sharing() {
    let fixture = ScanFixture::healthy().table("orders", |_| {}).admit();
    let owner = fixture.engine().spec();
    let grammars = [owner.grammar()];

    let run_case = |wanted: &[&str], covered_keys: &[&str]| -> Finding {
        let s = snapshot();
        let id = queries(&s)[0].id.clone();
        let mut histogram = about("missing-histogram", "shop.orders", &[&id]);
        histogram.title = "Missing histogram".into();
        histogram.facts.messages.title = Some("Missing histogram".into());
        histogram.summary = "Planner lacks column distribution.".into();
        histogram.facts.messages.summary = Some("Planner lacks column distribution.".into());
        histogram.facts.refine_role = Some(FindingRole::MissingHistogram);
        histogram.facts.histogram_columns = wanted.iter().map(|c| (*c).into()).collect();
        histogram.facts.catalog_refs = vec![observed_table("shop", "orders")];

        let mut findings = vec![histogram];
        for (i, key) in covered_keys.iter().enumerate() {
            let mut index = about("missing-index", &format!("shop.orders({i})"), &[&id]);
            index.facts.catalog_refs = vec![observed_table("shop", "orders")];
            index.facts.index_keys = vec![(*key).into()];
            index.fix = Some(Fix {
                summary: "Suggested index".into(),
                sql: Some(culprit_model::SuggestedSql::engine_statement("CREATE INDEX ix_orders ON shop.orders (id)")),
                cost: None,
            });
            findings.push(index);
        }
        let trace = refine(Rule(Policy::Histogram), &s, &mut findings);
        assert_eq!(trace.len(), 1);
        assert!(matches!(trace[0].outcome, RefinementOutcome::ColumnsCovered { .. }));
        findings.into_iter().next().unwrap()
    };

    let mut single = run_case(&["state", "region"], &["state"]);
    let expected_single =
        "An index is also suggested for state; once it exists the optimizer estimates from the index instead.";
    assert_eq!(single.caveats, vec![expected_single]);
    assert_eq!(single.facts.messages.other.len(), 1);
    crate::finding_names::redact_finding_fields(&mut single, |facts| facts, &grammars, owner, &|_| None).unwrap();
    assert_eq!(single.caveats, vec![expected_single]);
    crate::finding_names::redact_finding_fields(&mut single, |facts| facts, &grammars, owner, &|_| None).unwrap();
    assert_eq!(single.caveats, vec![expected_single]);

    let mut pair = run_case(&["state", "region", "country"], &["state", "region"]);
    let expected_pair = "An index is also suggested for state and region; once it exists the optimizer estimates from the index instead.";
    assert_eq!(pair.caveats, vec![expected_pair]);
    crate::finding_names::redact_finding_fields(&mut pair, |facts| facts, &grammars, owner, &|_| None).unwrap();
    assert_eq!(pair.caveats, vec![expected_pair]);

    let mut expression = run_case(&["lower('secret')", "region"], &["lower('secret')"]);
    assert_eq!(
        expression.caveats,
        vec![
            "An index is also suggested for lower('secret'); once it exists the optimizer estimates from the index instead."
        ]
    );
    crate::finding_names::redact_finding_fields(&mut expression, |facts| facts, &grammars, owner, &|_| None).unwrap();
    assert_eq!(
        expression.caveats,
        vec![
            "An index is also suggested for lower('?'); once it exists the optimizer estimates from the index instead."
        ]
    );
}
