//! Which findings explain a part of another one, and which only look like it.
use super::{super::test_support::*, Decision, Policy, decide as decide_in};
use crate::cause::{Places, identify};
use crate::refine::{RefinePolicy::Coverage as Rule, lifecycle};
use culprit_model::{
    Fix, Severity,
    finding::{
        CatalogObjectRef, Category, ElapsedTimeExplanation, Finding, FindingCause, FindingRole, FindingStatement,
        QueryRef, SubjectKind,
    },
    plan::{NodeKind, PlanKind, PlanWarning},
    refinement::RefinementOutcome,
    workload::family::RecordedWork,
};

fn decide(policy: Policy, s: &Snapshot, findings: &[Finding]) -> Vec<Decision> {
    with_context(s, |cx| decide_in(policy, cx, findings))
}

fn about(check: &str, key: &str, query: &str) -> Finding {
    let mut f = finding(check, key, Category::Queries, subject(SubjectKind::Query, key));
    if check == "plan-insights" {
        f.facts.refine_role = Some(FindingRole::PlanInsights);
        f.facts.explains_elapsed_time = Some(ElapsedTimeExplanation::AtOwnSeverity);
    }
    f.queries = vec![QueryRef { id: query.into(), plan_node: None, note: None }];
    f.impact.db_time_share = Some(1.0);
    f.severity = Severity::High;
    f
}

/// Its first statement ran with a sort that spilled, over a hash join that spilled too.
fn spilling_sort_snapshot() -> Snapshot {
    let mut snapshot = snapshot();
    let mut plan = plan("orders", |sort| {
        let mut hash = sort.clone();
        hash.id = 3;
        hash.kind = NodeKind::Join;
        hash.op = "Hash Join".into();
        hash.warnings = vec![PlanWarning::Spill];
        sort.id = 8;
        sort.kind = NodeKind::Sort;
        sort.op = "Sort".into();
        sort.warnings = vec![PlanWarning::Spill];
        sort.children = vec![hash];
    });
    plan.kind = PlanKind::Actual;
    let workload = snapshot.workload.as_mut().unwrap();
    workload.queries.truncate(1);
    workload.total_time_ms = workload.queries[0].total_time_ms;
    workload.queries[0].plan = Some(plan);
    snapshot
}

fn sort_and_spill(snapshot: &Snapshot, sort_node: Option<u32>, spill_node: Option<u32>) -> Vec<Finding> {
    let id = &queries(snapshot)[0].id;
    let mut sort = about("plan-insights", "native-sort", id);
    sort.facts.cause = Some(FindingCause::Sort);
    sort.queries[0].plan_node = sort_node;
    let mut spill = about("plan-insights", "native-spill", id);
    spill.facts.cause = Some(FindingCause::Spill);
    spill.queries[0].plan_node = spill_node;
    vec![sort, spill]
}

fn index_pair(s: &Snapshot) -> Vec<Finding> {
    let mut candidate = about("filtered-scan", "shop.orders(state)", &queries(s)[0].id);
    candidate.subject = subject(SubjectKind::Table, "shop.orders");
    candidate.facts.catalog_refs = vec![CatalogObjectRef::Table { schema: "shop".into(), table: "orders".into() }];
    candidate.facts.index_keys = vec!["state".into()];
    candidate.fix = Some(Fix {
        summary: "Candidate index".into(),
        sql: Some(culprit_model::SuggestedSql::user_statement("CREATE INDEX ix_orders_state ON shop.orders (state)")),
        cost: None,
    });
    let mut fk = about("unindexed-fk", "shop.orders(state)", &queries(s)[0].id);
    fk.subject = candidate.subject.clone();
    fk.facts.catalog_refs = vec![
        candidate.facts.catalog_refs[0].clone(),
        CatalogObjectRef::ForeignKey { schema: "shop".into(), table: "orders".into(), name: "order_state".into() },
        CatalogObjectRef::Table { schema: "shop".into(), table: "states".into() },
    ];
    fk.facts.index_keys = candidate.facts.index_keys.clone();
    vec![candidate, fk]
}

#[test]
fn a_covered_finding_names_the_cause_that_remains() {
    let s = snapshot();
    let id = &queries(&s)[0].id;
    let mut findings = vec![about("heavy-query", id, id), about("regression", id, id)];
    let trace = refine(Rule(Policy::Heavy), &s, &mut findings);
    assert_eq!(findings.len(), 1);
    assert!(matches!(&trace[0].outcome,RefinementOutcome::Covered {by} if by==&vec![findings[0].id.to_string()]));
    assert_eq!(trace[0].finding, format!("heavy-query:{id}"));
}

#[test]
fn unknown_time_or_missing_allocating_queries_do_not_explain_time_away() {
    let s = snapshot();
    let id = &queries(&s)[0].id;
    let mut heavy = about("heavy-query", id, id);
    let cause = about("regression", id, id);
    heavy.impact.db_time_share = None;
    assert!(decide(Policy::Heavy, &s, &[heavy.clone(), cause.clone()]).is_empty());
    heavy.impact.db_time_share = Some(1.0);
    let mut mixed = cause;
    mixed.queries.push(QueryRef { id: "not-in-the-scan".into(), plan_node: None, note: None });
    assert!(decide(Policy::Heavy, &s, &[heavy, mixed]).is_empty());
}

#[test]
fn a_sort_with_no_statement_evidence_is_not_vacuously_covered() {
    let s = snapshot();
    let id = &queries(&s)[0].id;
    let mut sort = about("plan-insights", "big-sort:shop.orders", id);
    sort.facts.cause = Some(FindingCause::Sort);
    sort.queries.clear();
    assert!(decide(Policy::SpillSort, &s, &[sort, about("temp-spill", id, id)]).is_empty());
}

#[test]
fn recorded_temporary_work_does_not_cover_an_independent_sort_or_explain_query_time_away() {
    let s = spilling_sort_snapshot();
    let id = &queries(&s)[0].id;
    let mut sort = about("plan-insights", "sort", id);
    sort.facts.cause = Some(FindingCause::Sort);
    sort.queries[0].plan_node = Some(8);
    let heavy = about("heavy-query", id, id);
    let mut observed = about("temp-spill", id, id);
    observed.actionability = culprit_model::finding::Actionability::Information;
    observed.impact.db_time_share = None;
    observed.impact.time_ms_per_day = None;
    assert!(decide(Policy::SpillSort, &s, &[sort.clone(), observed.clone()]).is_empty());
    assert!(decide(Policy::Heavy, &s, &[heavy, observed]).is_empty());

    let mut confirmed = about("plan-warnings", "native-spill", id);
    confirmed.facts.cause = Some(FindingCause::Spill);
    confirmed.queries[0].plan_node = Some(8);
    assert_eq!(decide(Policy::SpillSort, &s, &[sort, confirmed]).len(), 1);
}

#[test]
fn observed_runtime_variation_does_not_explain_a_heavy_querys_measured_time_away() {
    use culprit_model::finding::{Actionability, FindingRuntimeVariation};
    let s = snapshot();
    let id = &queries(&s)[0].id;
    for shape in [
        FindingRuntimeVariation::PlanAverages { faster_plan: "fast".into(), slower_plan: "slow".into() },
        FindingRuntimeVariation::RuntimeTail,
    ] {
        let mut heavy = about("heavy-query", id, id);
        heavy.impact.time_ms_per_day = Some(1_000_000.0);
        let mut observation = about("embedded-runtime-observation", id, id);
        observation.facts.runtime_variation = Some(shape.clone());
        observation.actionability = Actionability::Information;
        observation.severity = Severity::Low;
        let mut findings = vec![heavy.clone(), observation];
        let trace = refine(Rule(Policy::Heavy), &s, &mut findings);
        assert!(trace.is_empty(), "a typed observed shape does not establish a cause");
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].severity, heavy.severity);
        assert_eq!(findings[0].impact.db_time_share, heavy.impact.db_time_share);
        assert_eq!(findings[0].impact.time_ms_per_day, heavy.impact.time_ms_per_day);
        assert_eq!(findings[0].queries.len(), 1);
        assert_eq!(findings[0].queries[0].id, *id);
        assert_eq!(findings[1].facts.runtime_variation, Some(shape));
    }
}

#[test]
fn only_the_same_native_spilling_sort_in_the_selected_actual_plan_covers_its_sort_finding() {
    let s = spilling_sort_snapshot();
    let mut findings = sort_and_spill(&s, Some(8), Some(8));
    let trace = refine(Rule(Policy::SpillSort), &s, &mut findings);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].facts.cause, Some(FindingCause::Spill));
    assert_eq!(trace.len(), 1);
    assert!(matches!(&trace[0].outcome, RefinementOutcome::Covered { by } if by == &vec![findings[0].id.to_string()]));
}

#[test]
fn a_hash_spill_or_an_unknown_operator_cannot_cover_an_independent_sort_in_the_same_statement() {
    let mut s = spilling_sort_snapshot();
    let plan = s.workload.as_mut().unwrap().queries[0].plan.as_mut().unwrap();
    plan.root.warnings.clear();
    assert!(decide(Policy::SpillSort, &s, &sort_and_spill(&s, Some(8), Some(3))).is_empty());
    let s = spilling_sort_snapshot();
    for (sort, spill) in [(None, Some(8)), (Some(8), None), (None, None), (Some(99), Some(99)), (Some(8), Some(3))] {
        assert!(decide(Policy::SpillSort, &s, &sort_and_spill(&s, sort, spill)).is_empty());
    }
    let mut grouped = sort_and_spill(&s, Some(8), Some(8));
    grouped[0].queries.push(QueryRef { id: "unqualified-statement".into(), plan_node: Some(8), note: None });
    assert!(decide(Policy::SpillSort, &s, &grouped).is_empty());
}

#[test]
fn absent_estimated_or_ambiguous_selected_plan_nodes_do_not_establish_operator_coverage() {
    for shape in ["estimated", "generic", "missing-plan", "wrong-kind", "no-verdict", "duplicate-node"] {
        let mut s = spilling_sort_snapshot();
        let query = &mut s.workload.as_mut().unwrap().queries[0];
        if shape == "missing-plan" {
            query.plan = None;
        } else {
            let plan = query.plan.as_mut().unwrap();
            match shape {
                "estimated" => plan.kind = PlanKind::Estimated,
                "generic" => plan.kind = PlanKind::Generic,
                "wrong-kind" => plan.root.kind = NodeKind::Join,
                "no-verdict" => plan.root.warnings.clear(),
                "duplicate-node" => plan.root.children[0].id = 8,
                _ => unreachable!(),
            }
        }
        assert!(decide(Policy::SpillSort, &s, &sort_and_spill(&s, Some(8), Some(8))).is_empty(), "{shape}");
    }
}

#[test]
fn a_candidate_withheld_for_missing_work_cannot_hide_the_foreign_key() {
    let mut s = snapshot();
    let w = s.workload.as_mut().unwrap();
    let q = &mut w.queries[0];
    q.mean_time_ms = 0.001;
    q.total_time_ms = 0.1;
    w.total_time_ms = 0.1;
    assert!(!with_context(&s, |cx| lifecycle::has_measured_index_work(&cx.snapshot, &index_pair(&s)[0])));
    for reverse in [false, true] {
        let mut findings = index_pair(&s);
        if reverse {
            refine(crate::refine::RefinePolicy::Lifecycle(lifecycle::Policy::IndexWork), &s, &mut findings);
        }
        refine(Rule(Policy::ForeignKey), &s, &mut findings);
        if !reverse {
            refine(crate::refine::RefinePolicy::Lifecycle(lifecycle::Policy::IndexWork), &s, &mut findings);
        }
        assert!(findings.iter().any(|f| f.check == "unindexed-fk"));
    }
    let material = snapshot();
    let mut findings = index_pair(&material);
    let trace = refine(Rule(Policy::ForeignKey), &material, &mut findings);
    assert_eq!(findings.len(), 1);
    assert!(matches!(&trace[0].outcome,RefinementOutcome::Covered {by} if by==&vec![findings[0].id.to_string()]));
}

#[test]
fn a_parent_lookup_cannot_cover_a_different_foreign_key_child_with_the_same_display_name() {
    let s = snapshot();
    let mut pair = index_pair(&s);
    for finding in &mut pair {
        finding.subject.name = "shop.eu.orders".into();
    }
    let parent = CatalogObjectRef::Table { schema: "shop.eu".into(), table: "orders".into() };
    let child = CatalogObjectRef::Table { schema: "shop".into(), table: "eu.orders".into() };
    pair[1].facts.catalog_refs = vec![
        child.clone(),
        CatalogObjectRef::ForeignKey { schema: "shop".into(), table: "eu.orders".into(), name: "order_state".into() },
        parent.clone(),
    ];
    for _ in 0..2 {
        pair[0].facts.catalog_refs = vec![parent.clone()];
        pair[0].fix.as_mut().unwrap().sql =
            Some(culprit_model::SuggestedSql::user_statement("CREATE INDEX ix_state ON \"shop.eu\".orders (state)"));
        assert!(decide(Policy::ForeignKey, &s, &pair).is_empty());
        pair[0].facts.catalog_refs = vec![child.clone()];
        pair[0].fix.as_mut().unwrap().sql =
            Some(culprit_model::SuggestedSql::user_statement("CREATE INDEX ix_state ON shop.\"eu.orders\" (state)"));
        assert_eq!(decide(Policy::ForeignKey, &s, &pair).len(), 1);
        pair[1].facts.catalog_refs.reverse();
    }
}

#[test]
fn filtered_or_sql_less_candidates_leave_foreign_key_advice_visible() {
    let s = snapshot();
    for sql in [
        None,
        Some(culprit_model::SuggestedSql::user_statement(
            "CREATE INDEX ix_orders_state ON shop.orders (state) WHERE state = 1",
        )),
    ] {
        let mut findings = index_pair(&s);
        findings[0].fix.as_mut().unwrap().sql = sql;
        refine(Rule(Policy::ForeignKey), &s, &mut findings);
        assert_eq!(findings.len(), 2);
    }
}

#[test]
fn a_rewrite_must_target_the_same_observed_table_as_the_scan() {
    let s = snapshot();
    let mut scan = index_pair(&s).remove(0);
    scan.subject.name = "shop.eu.orders".into();
    let observed = CatalogObjectRef::Table { schema: "shop.eu".into(), table: "orders".into() };
    scan.facts.catalog_refs = vec![observed.clone()];
    let mut rewrite = about("plan-insights", "non-sargable", &queries(&s)[0].id);
    rewrite.facts.cause = Some(FindingCause::PredicateRewrite);
    rewrite.subject = scan.subject.clone();
    let unrelated = CatalogObjectRef::Table { schema: "shop".into(), table: "eu.orders".into() };
    for refs in [Vec::new(), vec![unrelated]] {
        rewrite.facts.catalog_refs = refs;
        assert!(decide(Policy::Rewrite, &s, &[scan.clone(), rewrite.clone()]).is_empty());
    }
    rewrite.facts.catalog_refs = vec![observed];
    assert_eq!(decide(Policy::Rewrite, &s, &[scan, rewrite]).len(), 1);
}

#[test]
fn translating_human_text_does_not_change_coverage() {
    let s = spilling_sort_snapshot();
    let id = &queries(&s)[0].id;
    let mut rewrite = about("plan-insights", "non-sargable:shop.orders", id);
    rewrite.facts.cause = Some(FindingCause::PredicateRewrite);
    rewrite.subject = subject(SubjectKind::Table, "shop.orders");
    rewrite.facts.catalog_refs = vec![CatalogObjectRef::Table { schema: "shop".into(), table: "orders".into() }];
    let mut sort = about("plan-insights", "big-sort:shop.orders", id);
    sort.facts.cause = Some(FindingCause::Sort);
    sort.queries[0].plan_node = Some(8);
    let mut native_spill = about("plan-warnings", "native-spill", id);
    native_spill.facts.cause = Some(FindingCause::Spill);
    native_spill.queries[0].plan_node = Some(8);
    native_spill.severity = Severity::High;
    let mut plan_regression = about("plan-regression", id, id);
    plan_regression.facts.refine_role = Some(FindingRole::PlanRegression);
    plan_regression.facts.explains_elapsed_time = Some(ElapsedTimeExplanation::Direct);
    let pairs = [
        (Policy::Rewrite, vec![index_pair(&s).remove(0), rewrite]),
        (Policy::Heavy, vec![about("heavy-query", id, id), about("regression", id, id)]),
        (Policy::ForeignKey, index_pair(&s)),
        (Policy::Regression, vec![plan_regression, about("regression", id, id)]),
        (Policy::SpillSort, vec![sort, native_spill]),
    ];
    for (policy, mut findings) in pairs {
        let expected = decide(policy, &s, &findings);
        assert!(!expected.is_empty());
        for f in &mut findings {
            f.id = culprit_model::FindingId::parse("opaque:spill:force:unrelated").expect("valid fixture identifier");
            f.title = "Other title".into();
            f.summary = "Different wording".into();
            f.caveats = vec!["Other caveat".into()];
            f.verify = vec!["Other words".into()];
            for metric in &mut f.metrics {
                metric.label = "Translated evidence label".into();
                if metric.text.is_some() {
                    metric.text = Some("Translated evidence text".into());
                }
            }
            if let Some(fix) = &mut f.fix {
                fix.summary = "Other fix wording".into();
            }
        }
        assert_eq!(expected, decide(policy, &s, &findings));
    }
}

/// A finding of `check` about the statements `ids`, weighing `share` of database time.
fn weighing(check: &str, key: &str, ids: &[&str], share: f64) -> Finding {
    let mut f = finding(check, key, Category::Queries, subject(SubjectKind::Query, key));
    f.impact.db_time_share = Some(share);
    f.queries = ids.iter().map(|id| QueryRef { id: id.to_string(), plan_node: None, note: None }).collect();
    f
}

// The fresh MySQL reading: missing-histogram's guess about two statements' estimates (16% of database time, the
// two together) took away both heavy queries (8.5% and 7.9%), the planted scan with them. A finding explains a
// heavy query only by the time it measured in that statement.
#[test]
fn a_heavy_query_is_explained_only_by_the_time_a_finding_measured_in_it() {
    let mut s = snapshot();
    let workload = s.workload.as_mut().unwrap();
    workload.queries[0].total_time_ms = 85_000.0;
    workload.queries[1].total_time_ms = 79_000.0;
    workload.total_time_ms = 1_000_000.0;
    let w = s.workload.as_ref().unwrap();
    let ids = ["orders-by-state", "orders-by-day"];
    let shares: Vec<f64> = ids.iter().map(|id| w.query(id).map(|q| w.share_of(q.total_time_ms, q)).unwrap()).collect();
    let (a, b) = (shares[0], shares[1]);
    let heavy = |at: usize| weighing("heavy-query", ids[at], &ids[at..=at], shares[at]);
    let left = |cause: Finding| {
        let mut findings = vec![heavy(0), heavy(1), cause];
        refine(Rule(Policy::Heavy), &s, &mut findings);
        findings.into_iter().filter(|f| f.check == "heavy-query").map(|f| f.id.clone()).collect::<Vec<_>>()
    };
    // A guess at estimates measures no time: both stay.
    assert_eq!(left(weighing("missing-histogram", "shop.orders", &ids, a + b)).len(), 2);
    assert_eq!(left(weighing("stale-stats", "shop.orders", &ids, a + b)).len(), 2);
    assert_eq!(left(weighing("tuning-advice", "create-index:shop.orders(promo_code)", &ids, a + b)).len(), 2);
    // A scan both statements make is each one's time: both go.
    assert!(left(weighing("filtered-scan", "shop.orders(promo_code)", &ids, a + b)).is_empty());
    // Waits that are a third of their time together are a third of each one's: under half, both stay, though
    // the total passes half of either.
    assert!((a + b) / 3.0 >= a.min(b) * 0.5, "{a} {b}");
    assert_eq!(left(weighing("hot-rows", "shop.orders", &ids, (a + b) / 3.0)).len(), 2);
    // A native-looking recommendation without matching population evidence cannot explain these runs.
    let mut force = weighing("tuning-advice", "opaque-force", &ids[..1], a);
    force.facts.recommended_plan =
        Some(culprit_model::finding::FindingPlanRecommendation { plan: "42".into(), cpu_saved_share: None });
    assert_eq!(left(force).len(), 2);
}

#[test]
fn a_regression_covers_a_plan_change_of_the_same_statement() {
    let s = snapshot();
    let (id, other) = (&queries(&s)[0].id, &queries(&s)[1].id);
    let covered = |by: Finding| !decide(Policy::Regression, &s, &[about("plan-regression", id, id), by]).is_empty();
    assert!(covered(about("regression", id, id)));
    assert!(!covered(about("regression", other, other)));
    assert!(!covered(about("lock-time", id, id)));
    let alone = [about("regression", id, id), about("regression", "again", id)];
    assert!(decide(Policy::Regression, &s, &alone).is_empty(), "neither says the plan changed");
}

/// The cause must weigh at least as much as the heavy query and hold half of its time.
#[test]
fn a_heavy_query_is_covered_by_half_its_time_at_its_own_grade() {
    let s = snapshot();
    let id = &queries(&s)[0].id;
    let covered = |severity: Severity, share: f64| {
        let mut heavy = about("heavy-query", id, id);
        (heavy.severity, heavy.impact.db_time_share) = (Severity::Medium, Some(0.4));
        let mut cause = about("plan-insights", id, id);
        (cause.severity, cause.impact.db_time_share) = (severity, Some(share));
        !decide(Policy::Heavy, &s, &[heavy, cause]).is_empty()
    };
    assert!(covered(Severity::Medium, 0.2));
    assert!(covered(Severity::High, 0.2));
    assert!(!covered(Severity::Medium, 0.19));
    assert!(!covered(Severity::Low, 0.4));
}

#[test]
fn a_covered_finding_names_its_table_in_the_trace() {
    let s = snapshot();
    let mut findings = index_pair(&s);
    findings[1].subject = subject(SubjectKind::Table, "shop.orders");
    let trace = refine(Rule(Policy::ForeignKey), &s, &mut findings);
    assert_eq!(trace[0].tables, ["shop.orders"]);
    let id = &queries(&s)[0].id;
    let mut findings = vec![about("plan-regression", id, id), about("regression", id, id)];
    assert_eq!(refine(Rule(Policy::Regression), &s, &mut findings)[0].tables, [""; 0]);
}

#[test]
fn a_statement_has_one_finding_about_how_much_of_the_recorded_work_it_did() {
    let s = snapshot();
    let id = &queries(&s)[0].id;
    let recorded = |hash: &str| {
        let work = RecordedWork { calls: 1.0, elapsed_ms: Some(1.0), ..RecordedWork::nothing() };
        let fixture = culprit_check_kit::test_support::ScanFixture::healthy();
        let fixture = fixture.recorded_statement(hash, &[("1", work)]).admit();
        let ranked = fixture.base().fields().workload.as_ref().unwrap().contributors.as_ref().unwrap();
        let statement = ranked.statements[0].clone();
        Some(Box::new(FindingStatement {
            statement,
            shares: vec![],
            over_day: vec![],
            call_pattern: None,
            omitted_plans: 0,
        }))
    };
    let says = |check: &str, severity, hash: Option<&str>| {
        let mut finding = about(check, id, id);
        finding.severity = severity;
        finding.facts.recorded_statement = hash.and_then(recorded);
        finding
    };
    let left = |findings: Vec<Finding>| {
        let mut findings = findings;
        refine(Rule(Policy::Statement), &s, &mut findings);
        findings.iter().map(|finding| finding.check.to_string()).collect::<Vec<_>>()
    };
    use Severity::{Low, Medium};
    let all = |lock| {
        vec![
            says("work-share", Low, Some("0A")),
            says("lock-time", lock, Some("0A")),
            says("heavy-query", Medium, Some("0A")),
        ]
    };
    assert_eq!(left(all(Low)), ["heavy-query"]);
    assert_eq!(left(all(Medium)), ["heavy-query"], "the time comes before the locks");
    assert_eq!(left(all(Severity::High)), ["lock-time"], "the most severe one stays");
    assert_eq!(left(vec![says("work-share", Low, Some("0A")), says("lock-time", Low, Some("0A"))]), ["lock-time"]);
    let others =
        vec![says("work-share", Low, Some("0A")), says("lock-time", Low, Some("0B")), says("heavy-query", Low, None)];
    assert_eq!(left(others).len(), 3, "another statement and one without a proof");

    // One check finds it first, and in a later hour another one speaks for it. It stays the case that it was.
    let case = |mut findings: Vec<Finding>| {
        refine(Rule(Policy::Statement), &s, &mut findings);
        let [finding] = findings.as_slice() else { panic!("one finding for the statement") };
        identify(Places { own: "shop", server: None }, finding, |_| None).unwrap()
    };
    let first = case(vec![says("work-share", Low, Some("0A"))]);
    for later in [all(Low), all(Severity::High), vec![says("heavy-query", Medium, Some("0A"))]] {
        assert_eq!(case(later), first);
    }
    assert_ne!(case(vec![says("heavy-query", Medium, Some("0B"))]), first);
}
