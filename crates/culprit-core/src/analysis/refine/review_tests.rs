//! Regressions at evidence boundaries: missing entries, ambiguous schemas, display changes and partial groups.
#[cfg(test)]
use super::RefineFixture;
use super::{
    BTreeMap, Finding, FindingCause, Severity, Snapshot, SubjectKind, indexes, merge, queries, support, writes,
};
use crate::QueryCosts;
use culprit_model::finding::{
    CatalogObjectRef, Category, FindingLargeRows, FindingLogWrite, FindingPlanChange, QueryRef,
};
use culprit_model::refinement::RefinementOutcome;
use culprit_model::{Fix, Metric};

fn snapshot() -> Snapshot {
    let mut s: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
    let w = s.workload.as_mut().unwrap();
    w.timeline = None;
    w.window_hours = Some(24.0);
    w.queries.truncate(2);
    for q in &mut w.queries {
        q.executions = 100.0;
        q.total_time_ms = 1_000_000.0;
        q.mean_time_ms = 10_000.0;
        q.first_seen = None;
        q.last_seen = None;
        q.trend = None;
        q.plan = None;
        q.costs = None;
    }
    w.total_time_ms = 2_000_000.0;
    s
}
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
fn index_requests_and_scans_cannot_join_on_a_dotted_subject_label() {
    let s = snapshot();
    let id = &s.queries()[0].id;
    let mut scan = finding("filtered-scan", "scan", &[id]);
    scan.subject.name = "shop.eu.orders".into();
    scan.facts.index_keys = vec!["state".into()];
    scan.facts.catalog_refs = vec![observed_table("shop", "eu.orders")];
    let mut request = finding("missing-index", "request", &[id]);
    request.subject = scan.subject.clone();
    request.facts.index_keys = scan.facts.index_keys.clone();
    let rule = indexes::Rule(indexes::Policy::MissingScan);
    for refs in [
        Vec::new(),
        vec![observed_table("shop.eu", "orders")],
        vec![observed_table("shop", "eu.orders"), observed_table("shop.eu", "orders")],
    ] {
        request.facts.catalog_refs = refs;
        let mut findings = vec![scan.clone(), request.clone()];
        assert!(rule.refine_fixture_traced(&s, &mut findings).is_empty());
        assert_eq!(findings.len(), 2);
    }
    request.facts.catalog_refs = scan.facts.catalog_refs.clone();
    let mut findings = vec![scan, request];
    assert_eq!(rule.refine_fixture_traced(&s, &mut findings).len(), 1);
    assert_eq!(findings.len(), 1);
}

#[test]
fn index_keys_are_not_parsed_from_ids_or_display_labels() {
    let s = snapshot();
    let id = &s.queries()[0].id;
    let mut scan = finding("filtered-scan", "shop.orders(unrelated)", &[id]);
    scan.facts.index_keys = vec!["state,code".into()];
    scan.facts.catalog_refs = vec![observed_table("shop", "orders")];
    let mut request = finding("missing-index", "shop.orders(other)", &[id]);
    request.facts.index_keys = vec!["state,code".into()];
    request.facts.catalog_refs = scan.facts.catalog_refs.clone();
    let mut findings = vec![scan, request];
    let trace = indexes::Rule(indexes::Policy::MissingScan).refine_fixture_traced(&s, &mut findings);
    assert_eq!(findings.len(), 1);
    assert!(matches!(&trace[0].outcome,RefinementOutcome::Absorbed {into} if **into==*findings[0].id));
}

#[test]
fn histogram_coverage_needs_an_actionable_leading_key() {
    let mut s = snapshot();
    let id = s.queries()[0].id.clone();
    let mut histogram = finding("missing-histogram", "shop.orders", &[&id]);
    histogram.facts.refine_role = Some(culprit_model::finding::FindingRole::MissingHistogram);
    histogram.facts.histogram_columns = vec!["state".into(), "region".into()];
    histogram.facts.catalog_refs = vec![observed_table("shop", "orders")];
    histogram.metrics = vec![Metric::text("Renamed column label", "unrelated")];
    let mut index = finding("missing-index", "shop.orders(unrelated)", &[&id]);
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
    let trace = indexes::Rule(indexes::Policy::Histogram).refine_fixture_traced(&s, &mut findings);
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
        assert!(indexes::Rule(indexes::Policy::Histogram).refine_fixture_traced(&s, &mut findings).is_empty());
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
        indexes::Rule(indexes::Policy::Histogram).refine_fixture_traced(&s, &mut findings).is_empty(),
        "a cheap candidate will not retain SQL to cover the histogram"
    );
}

#[test]
fn scan_causality_uses_the_recorded_plan_transition() {
    let mut s = snapshot();
    let q = &mut s.workload.as_mut().unwrap().queries[0];
    let mut before = q.plans.first().unwrap().clone();
    before.id = "before".into();
    before.executions = 20.0;
    before.logical_reads = Some(20.0 * 100.0);
    before.mean_time_ms = 10.0;
    let mut after = before.clone();
    after.id = "after".into();
    after.logical_reads = Some(20.0 * 110.0);
    after.mean_time_ms = 50.0;
    let mut unrelated = before.clone();
    unrelated.id = "unrelated-fast".into();
    unrelated.logical_reads = Some(20.0);
    unrelated.mean_time_ms = 1.0;
    q.plan_id = Some("after".into());
    q.plans = vec![before, after, unrelated];
    let id = q.id.clone();
    let mut scan = finding("filtered-scan", "shop.orders(state)", &[&id]);
    scan.queries[0].plan_node = Some(2);
    let mut regression = finding("regression", &id, &[&id]);
    regression.facts.plan_change = Some(FindingPlanChange { from: "before".into(), to: "after".into() });
    let mut findings = vec![regression.clone(), scan.clone()];
    assert!(
        queries::Rule(queries::Policy::ScanRegression).refine_fixture_traced(&s, &mut findings).is_empty(),
        "an unrelated fast plan cannot establish that the transition caused a scan"
    );
    s.workload.as_mut().unwrap().queries[0].plans[1].logical_reads = Some(20.0 * 1000.0);
    let mut findings = vec![regression.clone(), scan.clone()];
    assert_eq!(queries::Rule(queries::Policy::ScanRegression).refine_fixture_traced(&s, &mut findings).len(), 1);
    assert!(findings[0].summary.contains("plan before read about 100 pages"));
    regression.facts.plan_change = None;
    regression.metrics.push(Metric::text("Plan change", "before → after"));
    let mut findings = vec![regression, scan];
    assert!(
        queries::Rule(queries::Policy::ScanRegression).refine_fixture_traced(&s, &mut findings).is_empty(),
        "a display label cannot supply missing transition evidence"
    );
}

#[test]
fn native_recommendations_remain_independent_from_observed_plan_population_differences() {
    let s = snapshot();
    let (id, other) = (&s.queries()[0].id, &s.queries()[1].id);
    let mut recommendation = finding("tuning-advice", &format!("force:{id}"), &[id]);
    recommendation.facts.refine_role = Some(culprit_model::finding::FindingRole::TuningAdvice);
    recommendation.facts.explains_elapsed_time = Some(culprit_model::finding::ElapsedTimeExplanation::Direct);
    recommendation.facts.recommended_plan =
        Some(culprit_model::finding::FindingPlanRecommendation { plan: "42".into(), cpu_saved_share: Some(0.5) });
    recommendation.impact.db_time_share = Some(0.8);
    recommendation.severity = Severity::Medium;
    recommendation.actionability = culprit_model::finding::Actionability::NeedsAttention;
    recommendation.fix = Some(culprit_model::Fix {
        summary: "native recommendation".into(),
        sql: Some(culprit_model::SuggestedSql::engine_statement("native authorized fix")),
        cost: None,
    });
    let mut observation = finding("parameter-sensitive", id, &[id]);
    observation.actionability = culprit_model::finding::Actionability::Information;
    observation.impact.db_time_share = Some(0.1);
    observation.facts.runtime_variation = Some(culprit_model::finding::FindingRuntimeVariation::PlanAverages {
        faster_plan: "43".into(),
        slower_plan: "44".into(),
    });
    let grouped = finding("regression", "grouped", &[id, other]);
    let mut findings = vec![recommendation, observation, grouped];
    let trace = queries::Rule(queries::Policy::PlanStory).refine_fixture_traced(&s, &mut findings);
    assert!(trace.is_empty(), "query identity alone does not establish a shared cause");
    assert_eq!(findings.len(), 3);
    assert_eq!(findings[0].severity, Severity::Medium);
    assert_eq!(findings[0].actionability, culprit_model::finding::Actionability::NeedsAttention);
    assert_eq!(
        crate::test_support::granted_fix(&s, findings[0].fix.as_ref().unwrap()).as_deref(),
        Some("native authorized fix")
    );
    assert_eq!(findings[0].impact.db_time_share, Some(0.8));
    assert_eq!(findings[1].impact.db_time_share, Some(0.1));
    assert_eq!(findings[1].actionability, culprit_model::finding::Actionability::Information);
    assert_eq!(findings[2].queries.len(), 2);
}

fn write_findings(s: &mut Snapshot, owner: &crate::TableStat) -> (Finding, Finding) {
    let q = &mut s.workload.as_mut().unwrap().queries[0];
    q.rows = Some(100.0);
    q.costs = Some(QueryCosts {
        base: culprit_model::workload::QueryCosts { log_bytes: Some(10_000_000.0), ..Default::default() },
        ..Default::default()
    });
    let id = q.id.clone();
    let mut log = finding("log-volume", &id, &[&id]);
    log.facts.refine_role = Some(culprit_model::finding::FindingRole::LogVolume);
    log.facts.explains_elapsed_time = Some(culprit_model::finding::ElapsedTimeExplanation::Direct);
    log.facts.log_write = Some(FindingLogWrite { bytes: 10_000_000.0, per_row: Some(100_000.0) });
    let mut large = finding("large-rows", &owner.qualified(), &[]);
    large.subject.name = owner.qualified();
    large.facts.catalog_refs =
        vec![CatalogObjectRef::Table { schema: owner.schema.clone(), table: owner.name.clone() }];
    large.facts.cause = Some(FindingCause::LargeRows);
    large.facts.large_rows = Some(FindingLargeRows { rows: 100.0, size: 100_000_000.0, large: 80_000_000.0 });
    (large, log)
}

#[test]
fn log_volume_and_cold_update_evidence_never_cross_dotted_catalog_names() {
    let mut s = snapshot();
    let mut owner = s.tables[0].clone();
    owner.schema = "tenant.eu".into();
    owner.name = "orders".into();
    owner.updates = Some(200.0);
    owner.storage = Some(Default::default());
    owner.storage.as_mut().unwrap().hot_updates = Some(100.0);
    let mut other = owner.clone();
    other.schema = "tenant".into();
    other.name = "eu.orders".into();
    other.updates = Some(10_000.0);
    let (large, log) = write_findings(&mut s, &owner);
    let mut cold = finding("hot-updates", &owner.qualified(), &[]);
    cold.subject.name = owner.qualified();
    cold.facts.catalog_refs = large.facts.catalog_refs.clone();
    cold.facts.cause = Some(FindingCause::HotUpdates);
    s.tables = vec![owner, other];
    s.columns.clear();
    for _ in 0..2 {
        for (policy, target) in [(writes::Policy::LargeValues, &large), (writes::Policy::ColdUpdates, &cold)] {
            let rule = writes::Rule(policy);
            s.workload.as_mut().unwrap().queries[0].text = "UPDATE [tenant].[eu.orders] SET payload = @p0".into();
            let mut unrelated = vec![target.clone(), log.clone()];
            assert!(rule.refine_fixture_traced(&s, &mut unrelated).is_empty());
            assert_eq!(unrelated.len(), 2);

            s.workload.as_mut().unwrap().queries[0].text = "UPDATE [tenant.eu].[orders] SET payload = @p0".into();
            let mut matched = vec![target.clone(), log.clone()];
            assert_eq!(rule.refine_fixture_traced(&s, &mut matched).len(), 1);
            assert_eq!(matched.len(), 1);
            assert_eq!(matched[0].queries[0].id, log.queries[0].id);

            let mut unproven = vec![target.clone(), log.clone()];
            unproven[0].facts.catalog_refs.clear();
            assert!(rule.refine_fixture_traced(&s, &mut unproven).is_empty());
        }
        s.tables.reverse();
    }
}

#[test]
fn write_merges_keep_schemas_distinct_and_leave_ambiguous_names_alone() {
    let mut s = snapshot();
    let mut a = s.tables[0].clone();
    a.schema = "tenant_one".into();
    a.name = "orders".into();
    let mut b = a.clone();
    b.schema = "tenant_two".into();
    s.tables = vec![a, b];
    s.columns.clear();
    let owner = s.tables[0].clone();
    let (large, log) = write_findings(&mut s, &owner);
    for text in ["UPDATE tenant_two.orders SET payload = @p0", "UPDATE orders SET payload = @p0"] {
        s.workload.as_mut().unwrap().queries[0].text = text.into();
        let mut findings = vec![large.clone(), log.clone()];
        assert!(
            writes::Rule(writes::Policy::LargeValues).refine_fixture_traced(&s, &mut findings).is_empty(),
            "{text}"
        );
        assert_eq!(findings.len(), 2);
    }
    s.workload.as_mut().unwrap().queries[0].text = "UPDATE tenant_one.orders SET payload = @p0".into();
    let mut findings = vec![large, log];
    assert_eq!(writes::Rule(writes::Policy::LargeValues).refine_fixture_traced(&s, &mut findings).len(), 1);
    assert_eq!(findings[0].queries.len(), 1);
    assert!(findings[0].summary.contains("The statement below writes them"));
}

#[test]
fn absorption_keeps_each_querys_recorded_note() {
    let s = snapshot();
    let (id, other) = (&s.queries()[0].id, &s.queries()[1].id);
    let mut target = finding("lock-time", id, &[id]);
    target.facts.refine_role = Some(culprit_model::finding::FindingRole::LockTime);
    let mut source = finding("lock-time", other, &[other]);
    source.facts.refine_role = Some(culprit_model::finding::FindingRole::LockTime);
    source.queries[0].note = Some("Its own measured wait and period.".into());
    let mut findings = vec![target, source];
    let decision = merge::Absorption::decide(&s, &findings, 0, 1);
    decision.apply_state(&mut findings);
    decision.render(&mut findings, Some("Another statement's wait.".into()));
    decision.finish(&mut findings);
    assert_eq!(findings[0].queries[1].note.as_deref(), Some("Its own measured wait and period."));
}

#[test]
fn absorption_updates_share_labels_by_identity_and_preserves_custom_labels() {
    let s = snapshot();
    let (first, second) = (&s.queries()[0], &s.queries()[1]);
    let mut target = finding("heavy-query", &first.id, &[&first.id]);
    let source = finding("heavy-query", &second.id, &[&second.id]);
    support::apply_query_impact(
        &mut target,
        &culprit_check_kit::workload_finding::query_impact(s.workload.as_ref().unwrap(), &[first]).unwrap(),
    );
    // Display words can change independently of the numeric state and label identity.
    target.impact.label = "A translated share label".into();
    let mut findings = vec![target.clone(), source.clone()];
    let decision = merge::Absorption::decide(&s, &findings, 0, 1);
    decision.apply_state(&mut findings);
    decision.render(&mut findings, None);
    assert_eq!(findings[0].impact.db_time_share, Some(1.0));
    assert_eq!(findings[0].impact.label, culprit_model::format::database_time_share(1.0));

    // A custom label can have exactly the same words as a share label without becoming one.
    let custom = culprit_model::format::database_time_share(0.5);
    target.impact.set_label(&custom);
    let mut findings = vec![target, source];
    let decision = merge::Absorption::decide(&s, &findings, 0, 1);
    decision.apply_state(&mut findings);
    decision.render(&mut findings, None);
    assert_eq!(findings[0].impact.db_time_share, Some(1.0));
    assert_eq!(findings[0].impact.label, custom);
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
    use culprit_check_kit::engine_policy::{AnalysisPolicies, EngineAnalysisPolicy, PlanAnalysisPolicy};
    use culprit_check_kit::plan_rule_labels::{InsightRole, InsightRule};
    use culprit_portable_roster::engine_ids::SQLITE;
    use culprit_sqlite_portable::plan::SqlitePlanRule;
    use std::sync::Arc;

    // A caller can use its own label for the native rule. Rebuilding the group
    // after its FK evidence moves must use the same policy as the original.
    static OWNER_ID: culprit_model::EngineId = SQLITE;
    static OWNER: EngineAnalysisPolicy = EngineAnalysisPolicy {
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
