//! Which findings tell the same story about a statement whose plan changed.
use super::{super::test_support::*, Policy, ReadChange, add_metrics, timeline as timeline_in};
use crate::refine::{RefineContext, RefineHost, RefinePolicy::Queries as Rule, RefineSnapshot, RefinementInputs};
use crate::tests::queries::{parameter_sensitive, plan, recorded_durations, unstable};
use culprit_check_kit::test_support::{FixtureScan, ScanFixture};
use culprit_model::{
    Counter, Metric, Severity, Unit, WorkloadKind,
    finding::{
        Category, Finding, FindingPlanChange, FindingRole, FindingRuntimeVariation, PlanTimelineWording, QueryRef,
        SubjectKind,
    },
    key,
    workload::{
        DistributionPopulation, RuntimeDistribution, RuntimeDistributionOrigin, RuntimeDuration,
        RuntimeHistogramBucket, RuntimeQuantile, Spread,
    },
};

fn timeline(s: &Snapshot, source: &Finding, named: bool) -> Option<String> {
    with_context(s, |cx| timeline_in(cx, source, named))
}

/// The host says that native advice covers the statements the scan measured.
fn matching_tuning_population<R>(s: &Snapshot, read: impl FnOnce(&RefineContext<'_, Finding>) -> R) -> R {
    let fixture = admit(s);
    let inputs = RefinementInputs { matched_tuning_population: true, ..Default::default() };
    let snapshot = RefineSnapshot::from_base(fixture.base());
    read(&RefineContext::new(snapshot, fixture.engine().spec(), None, &inputs, RefineHost::portable()))
}

/// A finding of `check` about the statements `ids`.
fn about(check: &str, key: &str, ids: &[&str]) -> Finding {
    let mut f = finding(check, key, Category::Queries, subject(SubjectKind::Table, "shop.orders"));
    f.queries = ids.iter().map(|id| QueryRef { id: (*id).into(), plan_node: None, note: None }).collect();
    f
}

#[test]
fn merged_metrics_keep_distinct_keys_even_when_their_labels_match() {
    let subject = subject(SubjectKind::Query, "q1");
    let mut target = finding("temp-spill", "q1", Category::Queries, subject.clone());
    target.metrics = vec![Metric::new("Same label", 1.0, Unit::Count).keyed("first")];
    let mut source = finding("big-result", "q1", Category::Queries, subject);
    source.metrics = vec![
        Metric::new("Same label", 2.0, Unit::Count).keyed("second"),
        Metric::new("Renamed label", 3.0, Unit::Count).keyed("first"),
        Metric::new("Same label", 4.0, Unit::Count),
    ];
    add_metrics(&mut target, &source);
    assert_eq!(target.metrics.iter().map(|metric| metric.value).collect::<Vec<_>>(), [1.0, 2.0, 4.0]);
}

// Metrics keep their declared identity independently of their translated labels.
#[test]
fn translated_metrics_keep_their_units_and_native_keys() {
    let subject = subject(SubjectKind::Query, "q1");
    let mut source = finding("big-result", "q1", Category::Queries, subject.clone());
    source.metrics = vec![
        Metric::new("Exécutions", 30.0, Unit::Count).keyed(key!("common.metric.runs")),
        Metric::new("Lignes par exécution", 5.0, Unit::Rows),
    ];
    assert_ne!(source.metrics[0].label, "Runs");
    let mut target = finding("temp-spill", "q1", Category::Queries, subject);
    add_metrics(&mut target, &source);
    assert_eq!(target.metrics.len(), 2);
    assert!(target.metrics[0].is(key!("common.metric.runs")));
    assert_eq!(target.metrics[0].unit, Unit::Count);
    assert_eq!(target.metrics[1].label, "Lignes par exécution");
}

#[test]
fn plan_story_consumes_only_narration_for_the_same_query_and_plan_change() {
    let snapshot = snapshot();
    let query = &queries(&snapshot)[0].id;
    let mut told = finding(
        "extension-regression",
        query,
        culprit_model::finding::Category::Queries,
        subject(SubjectKind::Query, query),
    );
    told.queries = vec![QueryRef { id: query.clone(), plan_node: None, note: None }];
    told.facts.refine_role = Some(FindingRole::PlanRegression);
    let change = FindingPlanChange { from: "8".into(), to: "47".into() };
    told.facts.plan_change = Some(change.clone());
    assert!(timeline(&snapshot, &told, false).is_none());
    told.facts.plan_timeline = Some(PlanTimelineWording {
        query: query.clone(),
        change,
        single_query: "This query changed plans.".into(),
        named_query: "The named query changed plans.".into(),
    });
    assert_eq!(timeline(&snapshot, &told, true).as_deref(), Some("The named query changed plans."));
    told.facts.plan_change.as_mut().unwrap().to = "54".into();
    assert!(timeline(&snapshot, &told, true).is_none());
}

#[test]
fn timeline_merge_keeps_recorded_verify_messages_aligned_r44b_m4() {
    let snapshot = snapshot();
    let query = &queries(&snapshot)[0];
    let mut native = finding(
        "tuning-advice",
        "force",
        culprit_model::finding::Category::Queries,
        subject(SubjectKind::Query, &query.id),
    );
    native.queries = vec![QueryRef { id: query.id.clone(), plan_node: None, note: None }];
    native.facts.recommended_plan =
        Some(culprit_model::finding::FindingPlanRecommendation { plan: "8".into(), cpu_saved_share: Some(0.8) });
    native.impact.db_time_share = Some(0.9);
    native.severity = Severity::Medium;
    native.verify = vec!["Confirm the forced plan stays active.".into()];

    let mut timeline = native.clone();
    timeline.id = culprit_model::FindingId::parse("regression:original").expect("valid fixture identifier");
    timeline.check = culprit_model::CheckId::parse("regression").expect("valid fixture identifier");
    timeline.facts.refine_role = Some(FindingRole::Regression);
    timeline.facts.recommended_plan = None;
    let recorded_verify = culprit_model::message!("check.deadlocks.counter.verify");
    timeline.verify = vec![recorded_verify.render()];
    timeline.facts.messages.verify = vec![recorded_verify];

    let mut findings = vec![native, timeline];
    matching_tuning_population(&snapshot, |cx| Rule(Policy::PlanStory).apply(cx, &mut findings));
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].verify.len(), 2);
    assert_eq!(findings[0].facts.messages.verify.len(), 2, "recorded verify must align with target verify");
    assert_eq!(findings[0].facts.messages.verify[0].render(), findings[0].verify[0]);
    assert_eq!(findings[0].facts.messages.verify[1].render(), findings[0].verify[1]);
}

#[test]
fn scan_causality_uses_the_recorded_plan_transition() {
    let mut s = snapshot();
    let q = &mut s.workload.as_mut().unwrap().queries[0];
    let mut before = plan("before", 20.0, 10.0);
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
    let mut scan = about("filtered-scan", "shop.orders(state)", &[&id]);
    scan.queries[0].plan_node = Some(2);
    let mut regression = about("regression", &id, &[&id]);
    regression.facts.plan_change = Some(FindingPlanChange { from: "before".into(), to: "after".into() });
    let mut findings = vec![regression.clone(), scan.clone()];
    assert!(
        refine(Rule(Policy::ScanRegression), &s, &mut findings).is_empty(),
        "an unrelated fast plan cannot establish that the transition caused a scan"
    );
    s.workload.as_mut().unwrap().queries[0].plans[1].logical_reads = Some(20.0 * 1000.0);
    let mut findings = vec![regression.clone(), scan.clone()];
    assert_eq!(refine(Rule(Policy::ScanRegression), &s, &mut findings).len(), 1);
    assert!(findings[0].summary.contains("plan before read about 100 pages"));
    regression.facts.plan_change = None;
    regression.metrics.push(Metric::text("Plan change", "before → after"));
    let mut findings = vec![regression, scan];
    assert!(
        refine(Rule(Policy::ScanRegression), &s, &mut findings).is_empty(),
        "a display label cannot supply missing transition evidence"
    );
}

fn captured_tail() -> RuntimeDistribution {
    RuntimeDistribution {
        source: "fixture.log".into(),
        origin: RuntimeDistributionOrigin::CapturedRuns,
        population: DistributionPopulation::CapturedSamples { sample_count: Counter::new(1_000) },
        p50: Some(RuntimeQuantile::sample(1.0)),
        p95: Some(RuntimeQuantile::sample(1.0)),
        p99: Some(RuntimeQuantile::sample(2_000.0)),
        histogram: Vec::new(),
        issue: None,
    }
}

fn variable_runs(distribution: RuntimeDistribution) -> FixtureScan {
    ScanFixture::healthy()
        .workload(|workload| workload.kind = Some(WorkloadKind::SlowLog))
        .query("report", "SELECT total FROM app.orders WHERE region = ?", |query| {
            recorded_durations(query, 1_000.0, 15.0);
            query.spread = Some(Spread { distributions: vec![distribution], ..Default::default() });
        })
        .query("other", "SELECT tax FROM app.orders WHERE region = ?", |_| {})
        .admit()
}

#[test]
fn the_deviation_and_percentiles_of_the_same_logged_runs_become_one_finding() {
    let scan = variable_runs(captured_tail());
    let mut findings = [unstable(&scan), parameter_sensitive(&scan)].concat();
    assert_eq!(findings.len(), 2, "{findings:#?}");
    let before = findings[0].clone();
    let trace = refine(Rule(Policy::RunSpread), scan.base().fields(), &mut findings);
    assert_eq!((trace.len(), trace[0].finding.as_str()), (1, "parameter-sensitive:report"));
    let [left] = findings.as_slice() else { panic!("{findings:#?}") };
    assert_eq!((&left.id, left.severity, &left.impact), (&before.id, before.severity, &before.impact));
    assert!(left.metrics.iter().any(|metric| metric.is("check.parameter_sensitive.metric.p99")));
}

#[test]
fn a_different_statement_or_a_plan_change_keeps_its_own_finding() {
    let scan = variable_runs(captured_tail());
    let mut other = about("parameter-sensitive", "other", &["other"]);
    other.facts.runtime_variation = Some(FindingRuntimeVariation::RuntimeTail);
    let mut plans = about("parameter-sensitive", "report", &["report"]);
    plans.facts.runtime_variation =
        Some(FindingRuntimeVariation::PlanAverages { faster_plan: "43".into(), slower_plan: "44".into() });
    let mut findings = unstable(&scan);
    findings.extend([other, plans]);
    assert!(refine(Rule(Policy::RunSpread), scan.base().fields(), &mut findings).is_empty());
    assert_eq!(findings.len(), 3);
}

#[test]
fn the_slow_tail_needs_an_unstable_query_finding_for_that_same_statement() {
    let scan = variable_runs(captured_tail());
    let mut elsewhere = about("unstable-query", "other", &["other"]);
    elsewhere.facts.refine_role = Some(FindingRole::UnstableQuery);
    let same_query = about("heavy-query", "report", &["report"]);
    let mut findings = vec![elsewhere, same_query];
    findings.extend(parameter_sensitive(&scan));
    assert_eq!(findings.len(), 3);
    assert!(refine(Rule(Policy::RunSpread), scan.base().fields(), &mut findings).is_empty());
    assert_eq!(findings.len(), 3);
}

#[test]
fn a_partial_log_or_independent_native_histogram_does_not_explain_the_same_executions() {
    let mut partial = captured_tail();
    partial.population = DistributionPopulation::CapturedSamples { sample_count: Counter::new(500) };
    let bucket = |from: f64, to: f64, runs: u64| RuntimeHistogramBucket {
        lower: RuntimeDuration::Milliseconds { value: from },
        upper: RuntimeDuration::Milliseconds { value: to },
        samples: Counter::new(runs),
    };
    let buckets = vec![bucket(0.5, 1.0, 985), bucket(1_000.0, 2_000.0, 15)];
    let native = RuntimeDistribution::native_histogram("fixture.run_times", buckets);
    for distribution in [partial, native] {
        let scan = variable_runs(distribution);
        let mut findings = [unstable(&scan), parameter_sensitive(&scan)].concat();
        assert_eq!(findings.len(), 2, "{findings:#?}");
        assert!(refine(Rule(Policy::RunSpread), scan.base().fields(), &mut findings).is_empty());
    }
}

#[test]
fn native_recommendations_remain_independent_from_observed_plan_population_differences() {
    let s = snapshot();
    let (id, other) = (&queries(&s)[0].id, &queries(&s)[1].id);
    let mut recommendation = about("tuning-advice", &format!("force:{id}"), &[id]);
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
    let mut observation = about("parameter-sensitive", id, &[id]);
    observation.actionability = culprit_model::finding::Actionability::Information;
    observation.impact.db_time_share = Some(0.1);
    observation.facts.runtime_variation = Some(culprit_model::finding::FindingRuntimeVariation::PlanAverages {
        faster_plan: "43".into(),
        slower_plan: "44".into(),
    });
    let grouped = about("regression", "grouped", &[id, other]);
    let mut findings = vec![recommendation, observation, grouped];
    let trace = refine(Rule(Policy::PlanStory), &s, &mut findings);
    assert!(trace.is_empty(), "query identity alone does not establish a shared cause");
    assert_eq!(findings.len(), 3);
    assert_eq!(findings[0].severity, Severity::Medium);
    assert_eq!(findings[0].actionability, culprit_model::finding::Actionability::NeedsAttention);
    assert_eq!(
        findings[0].fix.as_ref().unwrap().sql,
        Some(culprit_model::SuggestedSql::engine_statement("native authorized fix"))
    );
    assert_eq!(findings[0].impact.db_time_share, Some(0.8));
    assert_eq!(findings[1].impact.db_time_share, Some(0.1));
    assert_eq!(findings[1].actionability, culprit_model::finding::Actionability::Information);
    assert_eq!(findings[2].queries.len(), 2);
}

// The fresh SQL Server reading: plan-regression:244 said to force the fast plan and filtered-scan to create an
// index, for one statement whose plan began scanning when the index it sought went away.
#[test]
fn a_scan_that_came_with_a_plan_change_carries_the_regression() {
    let mut s = snapshot();
    let q = &mut s.workload.as_mut().unwrap().queries[0];
    q.id = "8".into();
    q.plans = vec![plan("8", 20.0, 10.0), plan("47", 20.0, 10.0)];
    q.plan_id = Some("47".into());
    for p in q.plans.iter_mut() {
        p.logical_reads = Some(p.executions * if p.id == "47" { 5_700.0 } else { 3.0 });
    }
    let mut scan = about("filtered-scan", "shop.orders(shipped_at)", &["8"]);
    scan.queries[0].plan_node = Some(2);
    scan.summary = "One query plans to read every row of shop.orders.".into();
    scan.impact.db_time_share = Some(0.12);
    let mut regression = about("plan-regression", "8", &["8"]);
    regression.impact.db_time_share = Some(0.12);
    let change = culprit_model::finding::FindingPlanChange { from: "8".into(), to: "47".into() };
    let observed = "Query Store saw this query run with plan 8 at 9.5 ms on average until Oct 11, 10:44 UTC, and with plan 47 at 32 ms since Oct 11, 10:46 UTC (93 runs).";
    regression.facts.plan_change = Some(change.clone());
    regression.facts.plan_timeline = Some(culprit_model::finding::PlanTimelineWording {
        query: "8".into(),
        change,
        single_query: observed.into(),
        named_query: observed.replace("this query", "query 8"),
    });
    regression.summary = format!("{observed} The plan choice changed, typically after a statistics update.");
    regression.metrics.push(culprit_model::Metric::new("Fast plan", 9.5, culprit_model::Unit::Ms));
    let mut findings = vec![regression.clone(), scan.clone()];
    refine(Rule(Policy::ScanRegression), &s, &mut findings);
    assert_eq!(findings.len(), 1, "{:?}", findings.iter().map(|f| &f.id).collect::<Vec<_>>());
    assert_eq!(
        findings[0].summary,
        "One query plans to read every row of shop.orders. Query Store saw this query run with plan 8 at 9.5 ms on average until Oct 11, 10:44 UTC, and with plan 47 at 32 ms since Oct 11, 10:46 UTC (93 runs). The scan came with the plan change: plan 8 read about 3 pages a run, plan 47 reads about 5.7K."
    );
    assert!(findings[0].metrics.iter().any(|m| m.label == "Fast plan"));
    // A scan the plan doesn't show (SQL Server's index request alone) is another story: the regression stays.
    scan.queries[0].plan_node = None;
    let mut findings = vec![regression, scan];
    refine(Rule(Policy::ScanRegression), &s, &mut findings);
    assert_eq!(findings.len(), 2);
}

/// A scan came with a plan change when a run of the new plan reads more than twice what a run of the old one did.
#[test]
fn a_plan_change_is_compared_by_the_reads_of_one_run() {
    let told = |change: [&str; 2], shown: Option<&str>, runs: f64, reads: Option<f64>| {
        let mut s = snapshot();
        let q = &mut s.workload.as_mut().unwrap().queries[0];
        let variant = |id: &str, runs: f64, reads: Option<f64>| {
            let mut variant = plan(id, runs, 10.0);
            (variant.executions, variant.logical_reads) = (runs, reads);
            variant
        };
        q.plans = vec![variant("before", runs, reads), variant("after", 10.0, Some(3_000.0))];
        q.plan_id = shown.map(Into::into);
        let [from, to] = change.map(String::from);
        ReadChange::recorded(q, &FindingPlanChange { from, to }).map(|change| (change.before, change.after))
    };
    let changed = ["before", "after"];
    assert_eq!(told(changed, None, 10.0, Some(1_490.0)), Some((149.0, 300.0)));
    assert_eq!(told(changed, None, 10.0, Some(1_500.0)), None, "exactly twice");
    assert_eq!(told(changed, Some("after"), 10.0, Some(0.0)), Some((0.0, 300.0)));
    assert_eq!(told(changed, Some("before"), 10.0, Some(0.0)), None, "the scan is in another plan");
    assert_eq!(told(["after", "after"], None, 10.0, Some(0.0)), None);
    for (runs, reads) in
        [(0.0, 10.0), (-1.0, 10.0), (f64::NAN, 10.0), (f64::INFINITY, 10.0), (10.0, -1.0), (10.0, f64::NAN)]
    {
        assert_eq!(told(changed, None, runs, Some(reads)), None, "{runs} runs, {reads} reads");
    }
    assert_eq!(told(changed, None, 10.0, None), None);
}

/// Advice to go back to a plan tells the story of a change only when it names the plan.
#[test]
fn only_advice_that_names_a_plan_takes_the_story_of_its_change() {
    let joined = |role: FindingRole, plan: Option<&str>| {
        let s = snapshot();
        let id = queries(&s)[0].id.clone();
        let mut advice = about("tuning-advice", "force", &[&id]);
        advice.facts.refine_role = Some(role);
        advice.facts.recommended_plan = plan
            .map(|plan| culprit_model::finding::FindingPlanRecommendation { plan: plan.into(), cpu_saved_share: None });
        let mut regression = about("regression", &id, &[&id]);
        regression.facts.refine_role = Some(FindingRole::Regression);
        let mut findings = vec![advice, regression];
        matching_tuning_population(&s, |cx| Rule(Policy::PlanStory).apply(cx, &mut findings));
        findings.len() == 1
    };
    assert!(joined(FindingRole::TuningAdvice, Some("8")));
    assert!(!joined(FindingRole::TuningAdvice, None));
    assert!(!joined(FindingRole::MissingIndex, Some("8")));
}
