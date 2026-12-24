//! A statement whose runs differ widely: what its plans and its recorded distribution prove, and what they don't.
use super::ParameterSensitiveDiagnosis;
use crate::tests::queries::plan;
use culprit_check_kit::test_support::{FixtureScan, ScanFixture, findings_prepared, run};
use culprit_model::{
    finding::{Actionability, Confidence, Finding, FindingRuntimeVariation},
    workload::{
        DistributionPopulation, QueryStat, RuntimeDistribution, RuntimeDistributionOrigin, RuntimeDuration,
        RuntimeHistogramBucket, RuntimeQuantile, Spread,
    },
};

/// 980 of 1,000 runs took 2 ms with one plan, the other 20 took 3.4 s with another.
fn query() -> QueryStat {
    let scan = ScanFixture::healthy()
        .query("42", "SELECT id FROM app.orders WHERE customer_id = $1", |query| {
            query.plans = vec![plan("815", 980.0, 2.0), plan("685", 20.0, 3_400.0)];
            query.plans.iter_mut().for_each(|plan| plan.is_forced = Some(false));
            query.total_time_ms = query.plans.iter().map(|plan| plan.total_time_ms).sum();
            query.mean_time_ms = query.total_time_ms / query.executions;
        })
        .admit();
    scan.base().fields().workload.as_ref().unwrap().queries[0].clone()
}

fn snapshot(query: QueryStat) -> FixtureScan {
    ScanFixture::healthy()
        .workload(|workload| {
            workload.total_time_ms = query.total_time_ms;
            workload.queries = vec![query];
        })
        .admit()
}

fn evaluate(scan: &FixtureScan) -> Vec<Finding> {
    findings_prepared(scan, |scan| {
        run(scan, &ParameterSensitiveDiagnosis::bind(scan.base(), scan.policies(), |_| Ok(None)))
    })
}

fn observation(query: QueryStat) -> Finding {
    let mut findings = evaluate(&snapshot(query));
    assert_eq!(findings.len(), 1);
    findings.remove(0)
}

fn captured_distribution(p50: f64, p99: f64, bins: &[[f64; 3]]) -> RuntimeDistribution {
    RuntimeDistribution {
        source: "test.retained-runs".into(),
        origin: RuntimeDistributionOrigin::CapturedRuns,
        population: DistributionPopulation::CapturedSamples {
            sample_count: culprit_model::Counter::new(bins.iter().map(|b| b[2] as u64).sum()),
        },
        p50: Some(RuntimeQuantile::sample(p50)),
        p95: None,
        p99: Some(RuntimeQuantile::sample(p99)),
        histogram: bins
            .iter()
            .map(|[lower, upper, samples]| RuntimeHistogramBucket {
                lower: RuntimeDuration::Milliseconds { value: *lower },
                upper: RuntimeDuration::Milliseconds { value: *upper },
                samples: culprit_model::Counter::new(*samples as u64),
            })
            .collect(),
        issue: None,
    }
}
fn histogram() -> QueryStat {
    let mut query = query();
    query.plans.clear();
    query.spread = Some(Spread {
        distributions: vec![captured_distribution(
            2.0,
            900.0,
            &[[0.0, 2.0, 600.0], [2.0, 4.0, 380.0], [500.0, 1_000.0, 20.0]],
        )],
        ..Default::default()
    });
    query
}

#[test]
fn overlapping_missing_and_disjoint_plan_dates_never_establish_parameter_selected_plans_or_a_mutating_fix() {
    for dates in [
        None,
        Some(("2026-10-10T00:00:00Z", "2026-10-11T00:00:00Z")),
        Some(("2026-10-01T00:00:00Z", "2026-10-02T00:00:00Z")),
    ] {
        let mut query = query();
        if let Some((first, last)) = dates {
            query.plans[0].first_seen = Some(first.into());
            query.plans[0].last_seen = Some(last.into());
            query.plans[1].first_seen = Some("2026-10-10T12:00:00Z".into());
            query.plans[1].last_seen = Some("2026-10-11T00:00:00Z".into());
        }
        let finding = observation(query);
        assert_eq!(finding.actionability, Actionability::Information);
        assert_eq!(finding.confidence, Confidence::Medium);
        assert_eq!(finding.queries[0].id, "42");
        assert!(
            matches!(finding.facts.runtime_variation, Some(FindingRuntimeVariation::PlanAverages { ref faster_plan, ref slower_plan }) if faster_plan == "815" && slower_plan == "685")
        );
        assert!(finding.fix.as_ref().unwrap().sql.is_none());
        assert!(finding.fix.as_ref().unwrap().cost.is_none());
        assert!(
            finding
                .caveats
                .iter()
                .any(|text| text.contains("does not establish harmful parameter-sensitive plan reuse"))
        );
        assert!(!finding.summary.contains("side by side"));
    }
}

#[test]
fn native_forcing_and_compilation_cost_do_not_make_the_faster_observed_plan_a_safe_remedy() {
    let mut query = query();
    query.plans[0].is_forced = Some(true);
    query.costs =
        Some(culprit_model::workload::QueryCosts { plan_ms: Some(132.0), plans: Some(4.0), ..Default::default() });
    let finding = observation(query);
    assert!(finding.fix.as_ref().unwrap().sql.is_none());
    assert!(finding.fix.as_ref().unwrap().cost.is_none());
    assert!(finding.caveats.iter().any(|text| text.contains("marked forced")));
    assert!(!finding.summary.contains("compile on every"));
}

#[test]
fn measured_plan_and_statement_time_survive_without_counterfactual_savings_or_unweighted_averages() {
    let query = query();
    let time = query.total_time_ms;
    let finding = observation(query);
    assert_eq!(
        finding
            .metrics
            .iter()
            .find(|metric| metric.is("check.parameter_sensitive.metric.recorded_time"))
            .unwrap()
            .value,
        time
    );
    assert_eq!(
        finding
            .metrics
            .iter()
            .find(|metric| metric.is("check.parameter_sensitive.metric.slower_plan_time"))
            .unwrap()
            .value,
        68_000.0
    );
    assert_eq!(
        finding
            .metrics
            .iter()
            .find(|metric| metric.is("check.parameter_sensitive.metric.slower_plan_runs"))
            .unwrap()
            .value,
        20.0
    );
    assert!(finding.metrics.iter().all(|metric| !metric.label.contains("waste") && !metric.label.contains("saving")));
    assert_eq!(finding.impact.db_time_share, Some(1.0));
}

#[test]
fn histogram_counts_keep_their_own_denominator_without_assigning_lock_totals_to_the_tail() {
    let mut query = histogram();
    query.executions = 10_000.0;
    query.spread.as_mut().unwrap().lock_ms = Some(1_000_000.0);
    let finding = observation(query);
    assert!(matches!(finding.facts.runtime_variation, Some(FindingRuntimeVariation::RuntimeTail)));
    assert_eq!(
        finding
            .metrics
            .iter()
            .find(|metric| metric.is("check.parameter_sensitive.metric.histogram_samples"))
            .unwrap()
            .value,
        1_000.0
    );
    assert_eq!(
        finding.metrics.iter().find(|metric| metric.is("check.parameter_sensitive.metric.slow_runs")).unwrap().value,
        0.02
    );
    assert_eq!(
        finding
            .metrics
            .iter()
            .find(|metric| metric.is("check.parameter_sensitive.metric.recorded_locks"))
            .unwrap()
            .value,
        1_000_000.0
    );
    assert!(
        finding
            .summary
            .contains(&format!("20 of {} recorded histogram samples", culprit_model::format::count(1_000.0))),
        "{}",
        finding.summary
    );
    assert!(finding.caveats.iter().any(|text| text.contains("does not identify which calls waited")));
    assert!(finding.fix.as_ref().unwrap().sql.is_none());
    let mut zero_median = histogram();
    let spread = zero_median.spread.as_mut().unwrap();
    spread.distributions = vec![captured_distribution(0.0, 900.0, &[[0.0, 0.001, 980.0], [500.0, 1_000.0, 20.0]])];
    let observed = observation(zero_median);
    assert_eq!(
        observed.metrics.iter().find(|metric| metric.is("check.parameter_sensitive.metric.slow_runs")).unwrap().value,
        0.02,
        "zero-duration samples do not become the slow tail"
    );
}

#[test]
fn quantiles_without_a_histogram_do_not_invent_a_tail_count_or_exact_one_in_one_hundred_runs() {
    let mut query = histogram();
    query.spread.as_mut().unwrap().distributions[0].histogram.clear();
    let finding = observation(query);
    assert!(finding.title.contains("99th percentile"));
    assert!(!finding.title.contains("1 in 100"));
    assert!(finding.metrics.iter().all(|metric| !metric.is("check.parameter_sensitive.metric.slow_runs")));
    assert!(finding.metrics.iter().all(|metric| !metric.is("check.parameter_sensitive.metric.histogram_samples")));
}

#[test]
fn missing_median_and_malformed_native_bins_do_not_manufacture_a_distribution() {
    let mut query = histogram();
    query.spread.as_mut().unwrap().distributions[0].p50 = None;
    query.spread.as_mut().unwrap().distributions[0].p95 = Some(RuntimeQuantile::sample(2.0));
    assert!(evaluate(&snapshot(query)).is_empty(), "p95 or mean is not a median");
    assert!(serde_json::from_str::<culprit_model::Counter>(r#""-1""#).is_err());
    for malformed in ["negative-bound", "reversed", "infinite"] {
        let mut query = histogram();
        let bucket = &mut query.spread.as_mut().unwrap().distributions[0].histogram[2];
        match malformed {
            "negative-bound" => bucket.lower = RuntimeDuration::Milliseconds { value: -1.0 },
            "reversed" => bucket.upper = RuntimeDuration::Milliseconds { value: 4.0 },
            "infinite" => bucket.upper = RuntimeDuration::Milliseconds { value: f64::INFINITY },
            _ => unreachable!(),
        }
        assert!(evaluate(&snapshot(query)).is_empty());
    }
    let mut query = histogram();
    query.spread.as_mut().unwrap().distributions[0] =
        captured_distribution(2.0, 4.0, &[[0.0, 2.0, 600.0], [2.0, 4.0, 380.0], [500.0, 1_000.0, 2.0]]);
    assert!(evaluate(&snapshot(query)).is_empty(), "the counted tail needs several observations");
}

#[test]
fn invalid_plan_counters_and_duplicate_ids_do_not_authorize_plan_comparison() {
    for malformed in ["mean", "count", "total", "id", "foreign-population"] {
        let mut query = query();
        match malformed {
            "mean" => query.plans[0].mean_time_ms = f64::NAN,
            "count" => query.plans[0].executions = -1.0,
            "total" => query.plans[0].total_time_ms = f64::INFINITY,
            "id" => query.plans[0].id = query.plans[1].id.clone(),
            "foreign-population" => query.plans[0].executions = query.executions + 1.0,
            _ => unreachable!(),
        }
        assert!(evaluate(&snapshot(query)).is_empty(), "{malformed}");
    }
}

#[test]
fn recorded_compilation_context_preserves_null_values_without_pretending_they_were_runtime_inputs() {
    let mut query = query();
    query.plans[0].compiled = Some("@P1 = NULL, @P2 = (42)".into());
    let finding = observation(query);
    assert!(finding.caveats.iter().any(|text| text.contains("@P1 = NULL, @P2 = (42)")));
    assert!(
        finding.caveats.iter().any(|text| text.contains("does not establish the inputs of its recorded executions"))
    );
}

#[test]
fn native_variant_routing_is_context_and_does_not_establish_fault_or_mingle_parent_runtime() {
    use culprit_model::identity::{NativePlanIdentity, NativeQueryIdentity};
    let parent = NativeQueryIdentity { query_id: "7".into(), qualifiers: Default::default() };
    let mut query = query();
    query.variant_family = Some(culprit_model::workload::QueryVariantFamily {
        variant: NativeQueryIdentity { query_id: query.id.clone(), qualifiers: Default::default() },
        parent: parent.clone(),
        dispatcher: NativePlanIdentity { plan_id: "1".into(), query: parent, qualifiers: Default::default() },
    });
    assert!(query.variant_family.as_ref().unwrap().is_valid());
    let finding = observation(query.clone());
    assert!(finding.caveats.iter().any(|text| text.contains("native routed variant")));
    assert_eq!(finding.actionability, Actionability::Information);
    assert!(finding.fix.as_ref().unwrap().sql.is_none());
    query.plans[1].mean_time_ms = 3.0;
    query.plans[1].total_time_ms = query.plans[1].executions * 3.0;
    assert!(evaluate(&snapshot(query)).is_empty(), "a healthy native variant is not itself a fault");
}

#[test]
fn histogram_bounds_do_not_become_exact_percentiles_or_borrow_summary_extrema_and_counts() {
    let mut query = histogram();
    query.executions = 1.0;
    query.total_time_ms = 1.0;
    query.mean_time_ms = 1.0;
    query.max_time_ms = Some(1.0);
    let bins = query.spread.as_ref().unwrap().distributions[0].histogram.clone();
    query.spread.as_mut().unwrap().distributions = vec![RuntimeDistribution::native_histogram("native.buckets", bins)];
    let finding = observation(query);
    assert_eq!(finding.actionability, Actionability::Information);
    assert!(finding.caveats.iter().any(|value| value.contains("observed independently")));
    assert_eq!(
        finding.metrics.iter().find(|metric| metric.is("check.parameter_sensitive.metric.p99_upper")).unwrap().value,
        1_000.0
    );
    assert!(finding.fix.as_ref().unwrap().sql.is_none());
}

#[test]
fn quantiles_from_separate_reads_or_without_a_lower_bound_never_prove_a_tail() {
    let mut query = histogram();
    let summary = |source: &str, p50, p99| RuntimeDistribution {
        source: source.into(),
        origin: RuntimeDistributionOrigin::StatementSummary,
        population: DistributionPopulation::NativeCounters { sample_count: Some(culprit_model::Counter::new(1000)) },
        p50,
        p95: None,
        p99,
        histogram: Vec::new(),
        issue: None,
    };
    let upper =
        |value| RuntimeQuantile::HistogramUpperBound { lower: None, upper: RuntimeDuration::Milliseconds { value } };
    query.spread.as_mut().unwrap().distributions =
        vec![summary("first-read", Some(upper(2.0)), None), summary("later-read", None, Some(upper(900.0)))];
    assert!(evaluate(&snapshot(query.clone())).is_empty());
    query.spread.as_mut().unwrap().distributions = vec![summary("one-read", Some(upper(2.0)), Some(upper(900.0)))];
    assert!(evaluate(&snapshot(query)).is_empty(), "a high estimate supplies no p99 lower bound");
}

#[test]
fn invalid_or_unavailable_independent_reads_do_not_hide_a_good_captured_population() {
    let mut query = histogram();
    query.spread.as_mut().unwrap().distributions.insert(
        0,
        RuntimeDistribution::unavailable(
            "native.summary",
            RuntimeDistributionOrigin::StatementSummary,
            culprit_model::workload::RuntimeDistributionIssue::ReadUnavailable,
        ),
    );
    assert!(!evaluate(&snapshot(query.clone())).is_empty());
    query.spread.as_mut().unwrap().distributions[1].issue =
        Some(culprit_model::workload::RuntimeDistributionIssue::InconsistentPopulation);
    assert!(evaluate(&snapshot(query)).is_empty());
}

/// What the check reports when the captured plan of any statement was compiled for `parameters`.
fn compiled_for(query: QueryStat, parameters: &str) -> Finding {
    let scan = snapshot(query);
    let mut found = findings_prepared(&scan, |scan| {
        let recorded = Some(parameters.to_owned());
        run(
            scan,
            &ParameterSensitiveDiagnosis::bind(scan.base(), scan.policies(), move |position| {
                assert_eq!(position, 0);
                Ok(recorded.clone())
            }),
        )
    });
    assert_eq!(found.len(), 1);
    found.remove(0)
}

fn caveat(finding: &Finding, text: &str) -> bool {
    finding.caveats.iter().any(|caveat| caveat.contains(text))
}

fn has(finding: &Finding, metric: &str) -> bool {
    finding.metrics.iter().any(|reading| reading.is(metric))
}

#[test]
fn a_plan_without_an_id_or_with_a_negative_count_is_not_compared() {
    let mut unnamed = query();
    unnamed.plans[0].id = String::new();
    assert!(evaluate(&snapshot(unnamed)).is_empty());
    // A third plan is enough to doubt the counters of all of them.
    let mut negative = query();
    negative.plans.push(plan("900", -1.0, 3.0));
    assert!(evaluate(&snapshot(negative)).is_empty());
    let mut unread = query();
    unread.plans.push(plan("900", 1.0, 3.0));
    unread.plans[2].total_time_ms = f64::NAN;
    assert!(evaluate(&snapshot(unread)).is_empty());
}

#[test]
fn a_plan_is_compared_from_ten_runs_and_a_hundredth_of_them() {
    let slow = |runs: f64, of: f64| {
        let mut query = query();
        query.executions = of;
        query.plans = vec![plan("815", of - runs, 2.0), plan("685", runs, 3_400.0)];
        query.total_time_ms = query.plans.iter().map(|plan| plan.total_time_ms).sum();
        evaluate(&snapshot(query)).len()
    };
    assert_eq!(slow(10.0, 1_000.0), 1);
    assert_eq!(slow(9.0, 900.0), 0, "a hundredth of the runs, but fewer than ten");
    assert_eq!(slow(20.0, 2_000.0), 1);
    assert_eq!(slow(19.0, 2_000.0), 0, "more than ten runs, but under a hundredth");
}

#[test]
fn plans_differ_from_five_times_and_five_milliseconds() {
    let differ = |fast: f64, slow: f64| {
        let mut query = query();
        query.plans = vec![plan("815", 500.0, fast), plan("685", 500.0, slow)];
        query.total_time_ms = query.plans.iter().map(|plan| plan.total_time_ms).sum();
        evaluate(&snapshot(query)).len()
    };
    assert_eq!(differ(10.0, 50.0), 1);
    assert_eq!(differ(10.0, 49.0), 0);
    assert_eq!(differ(1.0, 6.0), 1);
    assert_eq!(differ(1.0, 5.9), 0);
}

#[test]
fn a_statement_under_a_hundredth_of_the_time_is_left_out() {
    let of = |share: f64| {
        let query = query();
        let total = query.total_time_ms / share;
        let scan = ScanFixture::healthy().workload(|workload| {
            workload.total_time_ms = total;
            workload.queries = vec![query];
        });
        evaluate(&scan.admit()).len()
    };
    assert_eq!(of(0.0101), 1);
    assert_eq!(of(0.0099), 0);
}

#[test]
fn a_tail_says_which_runs_it_was_read_from() {
    let summary = |change: fn(&mut culprit_model::workload::Workload)| {
        let query = histogram();
        let scan = ScanFixture::healthy().workload(|workload| {
            workload.total_time_ms = query.total_time_ms;
            workload.queries = vec![query];
            change(workload);
        });
        evaluate(&scan.admit()).remove(0).summary
    };
    let kept = summary(|workload| workload.kind = Some(culprit_model::WorkloadKind::SlowLog));
    assert!(kept.starts_with("Among the retained logged runs"), "{kept}");
    for other in [summary(|_| ()), summary(|workload| workload.kind = Some(culprit_model::WorkloadKind::PlanCache))] {
        assert!(other.starts_with("The retained runtime sample"), "{other}");
    }
}

#[test]
fn a_captured_plan_says_what_it_was_compiled_for() {
    let captured = |id: Option<&str>, compiled: Option<&str>| {
        let mut query = query();
        query.plans.push(plan("900", 0.0, 3.0));
        query.plan_id = id.map(Into::into);
        query.plans.iter_mut().for_each(|plan| plan.compiled = compiled.map(Into::into));
        compiled_for(query, "@P1 = 7")
    };
    for plan in ["815", "685"] {
        let finding = captured(Some(plan), None);
        assert!(caveat(&finding, &format!("Plan {plan} has recorded compilation context `@P1 = 7`")));
        assert_eq!(finding.caveats.iter().filter(|caveat| caveat.contains("compilation context")).count(), 1);
    }
    // Neither of the two plans is the captured one, or none was captured.
    assert!(!caveat(&captured(Some("900"), None), "compilation context"));
    assert!(!caveat(&captured(None, None), "compilation context"));
    // The workload's own record comes first, and an empty one says nothing.
    let recorded = captured(Some("815"), Some("@P1 = 8"));
    assert!(caveat(&recorded, "@P1 = 8") && !caveat(&recorded, "@P1 = 7"));
    assert!(!caveat(&captured(Some("815"), Some(" ")), "compilation context"));
}

#[test]
fn a_percentile_is_exact_only_when_runs_were_captured() {
    let exact = observation(histogram());
    assert!(has(&exact, "check.parameter_sensitive.metric.p99"));
    assert!(has(&exact, "check.parameter_sensitive.metric.typical_run"));
    assert!(!exact.summary.contains("not exact execution durations"), "{}", exact.summary);
    let mut counted = histogram();
    let distributions = &mut counted.spread.as_mut().unwrap().distributions;
    *distributions = vec![RuntimeDistribution::native_histogram("native.buckets", distributions[0].histogram.clone())];
    let counted = observation(counted);
    assert!(has(&counted, "check.parameter_sensitive.metric.p99_upper"));
    assert!(has(&counted, "check.parameter_sensitive.metric.median_upper"));
    assert!(counted.summary.contains("not exact execution durations"), "{}", counted.summary);
}

#[test]
fn only_a_measured_lock_time_is_said() {
    let locked = |ms: Option<f64>| {
        let mut query = histogram();
        query.spread.as_mut().unwrap().lock_ms = ms;
        let finding = observation(query);
        let said = caveat(&finding, "does not identify which calls waited");
        assert_eq!(said, has(&finding, "check.parameter_sensitive.metric.recorded_locks"));
        said
    };
    assert!(locked(Some(0.5)));
    assert!(!locked(Some(0.0)));
    assert!(!locked(Some(f64::INFINITY)));
    assert!(!locked(None));
}

#[test]
fn forcing_is_said_only_of_a_forced_plan() {
    assert!(!caveat(&observation(query()), "marked forced"));
    let mut unread = query();
    unread.plans.iter_mut().for_each(|plan| plan.is_forced = None);
    assert!(!caveat(&observation(unread), "marked forced"));
}
