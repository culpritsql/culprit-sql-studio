//! Regressions at evidence boundaries: missing entries, ambiguous schemas, display changes and partial groups.
use super::{BTreeMap, Finding, FindingCause, RefineFixture, Snapshot, SubjectKind, indexes, support};
use culprit_model::finding::{CatalogObjectRef, Category, QueryRef};
use culprit_model::refinement::RefinementOutcome;
fn finding(check: &str, key: &str, ids: &[&str]) -> Finding {
    let mut f = support::finding(check, key, Category::Queries, support::subject(SubjectKind::Table, "shop.orders"));
    f.queries = ids.iter().map(|id| QueryRef { id: (*id).into(), plan_node: None, note: None }).collect();
    f
}

fn observed_table(schema: &str, table: &str) -> CatalogObjectRef {
    CatalogObjectRef::Table { schema: schema.into(), table: table.into() }
}

#[test]
fn conflicting_catalog_rows_are_never_selected_by_position_or_case() {
    let mut source: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
    let mut first = source.tables[0].clone();
    first.schema = "Shop".into();
    first.name = "Orders".into();
    first.rows = Some(20_000.0);
    let mut second = first.clone();
    second.name = "orders".into();
    second.rows = Some(1.0);
    second.partition_of = Some("Shop.Parent".into());
    source.tables = vec![first, second];
    for _ in 0..2 {
        let captured = crate::Snapshot::try_from(source.clone()).unwrap();
        assert!(captured.base().table("Shop", "Orders").is_none());
        assert!(source.table("Shop", "Orders").is_none());
        assert!(source.table("elsewhere", "Orders").is_none());
        source.tables.reverse();
    }
    source.tables.pop();
    let captured = crate::Snapshot::try_from(source.clone()).unwrap();
    assert_eq!(captured.base().table("shop", "orders").unwrap().rows, Some(20_000.0));
    assert_eq!(source.table("shop", "orders").unwrap().rows, Some(20_000.0));
}

#[test]
fn only_the_selected_plan_request_can_be_covered_by_a_matching_index() {
    let mut s: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
    let query = s.workload.as_mut().unwrap().queries.iter_mut().find(|q| q.id == "8").unwrap();
    crate::analysis::plan_fixture::edit(query.plan.as_mut().unwrap(), |plan| {
        let mut unrelated = plan.index_hints[0].clone();
        unrelated.equality = vec![culprit_model::SqlIdent::new("other_filter").unwrap()];
        unrelated.inequality.clear();
        unrelated.impact_pct = 1.0;
        plan.index_hints.insert(0, unrelated);
    });
    let selected = crate::analysis::checks::test_kit_run(&crate::analysis::queries::PlanInsightsCheck, &s)
        .into_iter()
        .find(|f| f.id == "plan-insights:missing-index-hint:shop.orders")
        .expect("the strongest hint survives");
    let mut candidate = finding("missing-index", "shop.orders", &["8"]);
    candidate.facts.catalog_refs = vec![observed_table("shop", "orders")];
    let rule = indexes::Rule(indexes::Policy::PlanRequest);
    for (key, merged) in [("other_filter", false), ("shipped_at", true)] {
        candidate.facts.index_keys = vec![key.to_owned()];
        let mut findings = vec![selected.clone(), candidate.clone()];
        let trace = rule.refine_fixture_traced(&s, &mut findings);
        assert_eq!(trace.len(), usize::from(merged), "{key}");
        assert_eq!(findings.len(), if merged { 1 } else { 2 });
    }
    candidate.facts.catalog_refs.clear();
    let mut missing = vec![selected, candidate];
    assert!(rule.refine_fixture_traced(&s, &mut missing).is_empty());
}

#[test]
fn automatic_index_groups_keep_separate_schema_owners_despite_the_same_display_label() {
    let mut s: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/sqlite-demo.json")).unwrap();
    let mut original = s.queries().iter().find(|q| q.text.contains("LEFT OUTER JOIN")).unwrap().clone();
    original.id = "current-orders".into();
    original.executions = 100.0;
    original.total_time_ms = 100_000.0;
    original.mean_time_ms = 1000.0;
    let mut other = original.clone();
    other.id = "archive-orders".into();
    let mut archived = s.table("main", "orders").unwrap().clone();
    archived.schema = "archive".into();
    s.tables.push(archived);
    crate::analysis::plan_fixture::edit(other.plan.as_mut().unwrap(), |plan| {
        let node = plan.root.children.iter_mut().find(|n| n.facts.automatic_index.is_some()).unwrap();
        node.names.relation.as_mut().unwrap().schema = Some(culprit_model::SqlIdent::new("archive").unwrap());
    });
    let workload = s.workload.as_mut().unwrap();
    workload.queries = vec![original, other];
    workload.total_time_ms = 200_000.0;
    let groups: Vec<_> = crate::analysis::checks::test_kit_run(&crate::analysis::queries::PlanInsightsCheck, &s)
        .into_iter()
        .filter(|f| f.facts.cause == Some(FindingCause::AutomaticIndex))
        .collect();
    assert_eq!(groups.len(), 2);
    assert_ne!(groups[0].id, groups[1].id);
    for (schema, id) in [("main", "current-orders"), ("archive", "archive-orders")] {
        let group = groups.iter().find(|group| group.facts.catalog_refs == [observed_table(schema, "orders")]).unwrap();
        assert_eq!(group.queries.len(), 1);
        assert_eq!(group.queries[0].id, id);
    }
}

fn split_automatic_index_workload() -> Snapshot {
    let mut s: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/sqlite-demo.json")).unwrap();
    let mut original = s.queries().iter().find(|q| q.text.contains("LEFT OUTER JOIN")).unwrap().clone();
    original.id = "customer-join".into();
    original.executions = 100.0;
    original.total_time_ms = 100_000.0;
    original.mean_time_ms = 1000.0;
    let mut other = original.clone();
    other.id = "region-join".into();
    other.total_time_ms = 200_000.0;
    other.mean_time_ms = 2000.0;
    other.text = other.text.replace("customer_id", "region_id");
    fn change_key(n: &mut culprit_model::plan::PlanNode) {
        if let Some(index) = &mut n.facts_mut().automatic_index {
            index.columns.iter_mut().filter(|c| *c == "customer_id").for_each(|c| *c = "region_id".into());
        }
        if let Some(key) = n.props.get_mut("Automatic Index") {
            *key = key.replace("customer_id", "region_id");
        }
        if let Some(detail) = &mut n.detail {
            *detail = detail.replace("customer_id", "region_id");
        }
        if let Some(predicate) = &mut n.seek_predicate {
            *predicate = predicate.replace("customer_id", "region_id");
        }
        for child in &mut n.children {
            change_key(child);
        }
    }
    crate::analysis::plan_fixture::edit(other.plan.as_mut().unwrap(), |fixture| change_key(&mut fixture.root));
    let w = s.workload.as_mut().unwrap();
    w.queries = vec![original, other];
    w.total_time_ms = 300_000.0;
    s
}

#[test]
fn partial_automatic_index_transfer_keeps_the_callers_analysis_policy() {
    use culprit_check_kit::{
        SharedCheck,
        engine_policy::{AnalysisPolicies, EngineAnalysisPolicy, PlanAnalysisPolicy},
        plan_rule_labels::{InsightRole, InsightRule},
    };
    use culprit_portable_roster::engine_ids::SQLITE;
    use culprit_sqlite_portable::plan::SqlitePlanRule;
    use std::sync::Arc;

    // A caller can use its own label for the native rule. Rebuilding the group
    // after its FK evidence moves must use the same policy as the original.
    static OWNER_ID: culprit_model::EngineId = SQLITE;
    static OWNER: EngineAnalysisPolicy = EngineAnalysisPolicy {
        opt_in_checks: &[SharedCheck::PlanInsights, SharedCheck::UnindexedForeignKey],
        plan: &PlanAnalysisPolicy {
            insight_rules: &[InsightRule::new(
                SqlitePlanRule::AutomaticIndex.id(),
                culprit_model::catalog_key!("check.plan_insights.info.title"),
                InsightRole::Cause(FindingCause::AutomaticIndex),
            )],
            ..PlanAnalysisPolicy::DEFAULT
        },
        ..EngineAnalysisPolicy::default_for(&OWNER_ID)
    };
    let snapshot = split_automatic_index_workload();
    let roster = culprit_portable_roster::builtin_roster();
    let engine = roster.require(&SQLITE).unwrap();
    let custom = AnalysisPolicies::default().with_entry(&OWNER).unwrap();
    let report = crate::analysis::Pipeline::builtin()
        .with_policies(Arc::new(custom))
        .run_admitted(snapshot, &roster, engine)
        .unwrap();
    let remaining = report.findings.iter().find(|f| f.id == "plan-insights:automatic-index:orders").unwrap();
    assert_eq!(remaining.queries.len(), 1);
    let query = &remaining.queries[0];
    assert_eq!(query.id, "region-join");
    assert_eq!(query.note, Some(culprit_model::t!("check.plan_insights.info.title")));
}

#[test]
fn partial_automatic_index_transfer_remeasures_the_remaining_queries() {
    let s = split_automatic_index_workload();
    let group = crate::analysis::checks::test_kit_run(&crate::analysis::queries::PlanInsightsCheck, &s)
        .into_iter()
        .find(|f| f.id == "plan-insights:automatic-index:orders")
        .unwrap();
    assert_eq!(group.queries.len(), 2);
    let mut fk = finding("unindexed-fk", "main.orders(customer_id)", &[]);
    fk.subject.name = "main.orders".into();
    fk.facts.index_keys = vec!["customer_id".into()];
    let relation = |schema: &str| culprit_model::finding::CatalogObjectRef::Table {
        schema: schema.to_owned(),
        table: "orders".into(),
    };
    for owners in [vec![], vec![relation("archive")], vec![relation("main"), relation("archive")]] {
        fk.facts.catalog_refs = owners;
        let mut unrelated = vec![group.clone(), fk.clone()];
        assert!(
            indexes::Rule(indexes::Policy::AutomaticForeignKey).refine_fixture_traced(&s, &mut unrelated).is_empty()
        );
    }
    fk.facts.catalog_refs = vec![relation("main")];
    let mut findings = vec![group.clone(), fk.clone()];
    let trace = indexes::Rule(indexes::Policy::AutomaticForeignKey).refine_fixture_traced(&s, &mut findings);
    assert!(
        matches!(&trace[0].outcome,RefinementOutcome::EvidenceTransferred {queries,..} if queries==&vec!["customer-join".to_string()])
    );
    let remaining = &findings[0];
    assert_eq!(remaining.queries.len(), 1);
    assert_eq!(remaining.queries[0].id, "region-join");
    assert!((remaining.impact.db_time_share.unwrap() - 2.0 / 3.0).abs() < 1e-10);
    assert_eq!(remaining.metrics.iter().find(|m| m.label == "Average duration").unwrap().value, 2000.0);
    assert!(!remaining.summary.contains("same problem shows up in 2 queries"));
    assert_eq!(findings[1].queries[0].id, "customer-join");
    let mut incomplete = group;
    incomplete.queries.push(QueryRef { id: "missing-query".into(), plan_node: None, note: None });
    let mut findings = vec![incomplete, fk];
    assert!(
        indexes::Rule(indexes::Policy::AutomaticForeignKey).refine_fixture_traced(&s, &mut findings).is_empty(),
        "a partial merge cannot silently drop an unresolved reference"
    );
}

#[test]
fn built_in_refinement_treats_finding_ids_as_opaque() {
    for text in [
        include_str!("../../../../../fixtures/mssql-demo.json"),
        include_str!("../../../../../fixtures/postgres-demo.json"),
        include_str!("../../../../../fixtures/mysql-demo.json"),
    ] {
        let s: Snapshot = serde_json::from_str(text).unwrap();
        let detected: Vec<_> = crate::analysis::all()
            .iter()
            .filter(|check| {
                let info = {
                    let roster = culprit_portable_roster::builtin_roster();
                    check.info_in(culprit_model::CheckEngines::Admitted(&roster))
                };
                info.engines.contains(&s.server.engine)
                    && info.requires.iter().all(|capability| s.server.has(*capability))
            })
            .flat_map(|check| {
                let snapshot: &crate::SnapshotDraft = &s;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                check
                    .run_in(
                        snapshot,
                        culprit_model::engine_access::EngineAccess::admitted(owner),
                        culprit_model::CheckEngines::Admitted(&roster).plans(),
                    )
                    .unwrap()
            })
            .collect();
        assert!(!detected.is_empty());
        let mut expected = detected.clone();
        let mut actual = detected;
        let original: BTreeMap<_, _> = actual
            .iter_mut()
            .enumerate()
            .map(|(at, f)| {
                let old = std::mem::replace(
                    &mut f.id,
                    culprit_model::FindingId::try_from(format!("opaque:spill:force:{at}")).unwrap(),
                );
                (f.id.clone(), old)
            })
            .collect();
        for rule in culprit_checks::refine::BUILTIN_POLICIES {
            rule.refine_fixture(&s, &mut expected);
            rule.refine_fixture(&s, &mut actual);
        }
        for f in &mut actual {
            f.id = original[&f.id].clone();
        }
        assert_eq!(
            serde_json::to_value(expected).unwrap(),
            serde_json::to_value(actual).unwrap(),
            "{:?}",
            s.server.engine.clone()
        );
    }
}
