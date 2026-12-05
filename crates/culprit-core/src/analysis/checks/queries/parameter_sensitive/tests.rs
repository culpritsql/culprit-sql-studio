use super::*;
use crate::analysis::support::tests::sample;

use crate::{
    DistributionPopulation, RuntimeDistribution, RuntimeDistributionOrigin, RuntimeDuration, RuntimeHistogramBucket,
    RuntimeQuantile, Spread,
};

fn plan(id: &str, executions: f64, mean_time_ms: f64) -> PlanVariant {
    serde_json::from_value(serde_json::json!({
        "id": id, "executions": executions, "total_time_ms": executions * mean_time_ms,
        "mean_time_ms": mean_time_ms, "first_seen": null, "last_seen": null, "is_forced": false
    }))
    .unwrap()
}
fn query() -> QueryStat {
    let mut query = sample();
    query.id = "42".into();
    query.text = "SELECT id FROM dbo.orders WHERE customer_id=@P1".into();
    query.executions = 1_000.0;
    query.plans = vec![plan("815", 980.0, 2.0), plan("685", 20.0, 3_400.0)];
    query.total_time_ms = query.plans.iter().map(|plan| plan.total_time_ms).sum();
    query.mean_time_ms = query.total_time_ms / query.executions;
    query
}
fn snapshot(query: QueryStat) -> Snapshot {
    let mut snapshot = crate::analysis::waits::snapshot_with(crate::engine_ids::MSSQL);
    let workload = snapshot.workload.as_mut().unwrap();
    workload.total_time_ms = query.total_time_ms;
    workload.queries = vec![query];
    snapshot
}
fn observation(query: QueryStat) -> Finding {
    let snapshot = snapshot(query);
    let mut findings = {
        let snapshot: &crate::SnapshotDraft = &snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::Check::run_in(
            &ParameterSensitiveCheck,
            snapshot,
            crate::EngineAccess::admitted(owner),
            crate::CheckEngines::Admitted(&roster).plans(),
        )
    };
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
    query.costs = Some(crate::QueryCosts { plan_ms: Some(132.0), plans: Some(4.0), ..Default::default() });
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
        finding.summary.contains(&format!("20 of {} recorded histogram samples", crate::format::count(1_000.0))),
        "{}",
        finding.summary
    );
    assert!(finding.caveats.iter().any(|text| text.contains("does not identify which calls waited")));
    assert!(finding.fix.as_ref().unwrap().sql.is_none());
    let mut zero_median = histogram();
    let spread = zero_median.spread.as_mut().unwrap();
    spread.distributions = vec![captured_distribution(0.0, 900.0, &[[0.0, 0.001, 980.0], [500.0, 1_000.0, 20.0]])];
    let Shape::Tail { counted: Some(tail), .. } = tail_shape(&zero_median).unwrap() else {
        panic!("counted native tail")
    };
    assert_eq!(tail.slow_samples, 20, "zero-duration samples do not become the slow tail");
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
    assert!(tail_shape(&query).is_none(), "p95 or mean is not a median");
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
        assert!(tail_shape(&query).is_none());
    }
    let mut query = histogram();
    query.spread.as_mut().unwrap().distributions[0] =
        captured_distribution(2.0, 4.0, &[[0.0, 2.0, 600.0], [2.0, 4.0, 380.0], [500.0, 1_000.0, 2.0]]);
    assert!(tail_shape(&query).is_none(), "the counted tail needs several observations");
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
        assert!(plans_shape(&query).is_none(), "{malformed}");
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
fn the_same_typed_distribution_remains_an_observation_on_every_engine() {
    for engine in culprit_portable_roster::builtin_roster().engines().map(|owner| owner.id()) {
        let mut snapshot = snapshot(histogram());
        snapshot.server.engine = engine.clone();
        snapshot.pressure.get_or_insert_default().uptime_hours = Some(0.5);
        let findings = {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::Check::run_in(
                &ParameterSensitiveCheck,
                snapshot,
                crate::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
        };
        assert_eq!(findings.len(), 1, "{engine:?}");
        assert_eq!(findings[0].actionability, Actionability::Information);
        assert!(findings[0].fix.as_ref().unwrap().sql.is_none());
    }
}

#[test]
fn native_variant_routing_is_context_and_does_not_establish_fault_or_mingle_parent_runtime() {
    use crate::telemetry::{NativePlanIdentity, NativeQueryIdentity};
    let parent = NativeQueryIdentity { query_id: "7".into(), qualifiers: Default::default() };
    let mut query = query();
    query.variant_family = Some(crate::QueryVariantFamily {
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
    assert!(plans_shape(&query).is_none(), "a healthy native variant is not itself a fault");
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
    assert!(tail_shape(&query).is_none());
    query.spread.as_mut().unwrap().distributions = vec![summary("one-read", Some(upper(2.0)), Some(upper(900.0)))];
    assert!(tail_shape(&query).is_none(), "a high estimate supplies no p99 lower bound");
}

#[test]
fn invalid_or_unavailable_independent_reads_do_not_hide_a_good_captured_population() {
    let mut query = histogram();
    query.spread.as_mut().unwrap().distributions.insert(
        0,
        RuntimeDistribution::unavailable(
            "native.summary",
            RuntimeDistributionOrigin::StatementSummary,
            crate::RuntimeDistributionIssue::ReadUnavailable,
        ),
    );
    assert!(tail_shape(&query).is_some());
    query.spread.as_mut().unwrap().distributions[1].issue =
        Some(crate::RuntimeDistributionIssue::InconsistentPopulation);
    assert!(tail_shape(&query).is_none());
}

#[test]
fn the_kit_and_legacy_entries_word_the_same_observed_runtime_variation() {
    for query in [query(), histogram()] {
        let legacy = observation(query.clone());
        let snapshot = snapshot(query);
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let engine = roster.require(&snapshot.server.engine).unwrap();
        let contributions = culprit_check_kit::Contributions::default();
        let paired = snapshot.checked_pair().unwrap();
        let scan = Scan::open(paired.base(), engine, &contributions).unwrap();
        let fields = paired.base().fields();
        let evidence = crate::analysis::checks::pressure::kit::ScanEvidence::new(
            culprit_model::SectionProvenance {
                engine: engine.id(),
                scan_id: Some(fields.id.clone()),
                database: fields.identity.clone(),
                taken_at: fields.taken_at.clone(),
            },
            &snapshot,
        );
        let check = ParameterSensitiveDiagnosis { roster: &roster, snapshot: &evidence };
        let found = culprit_check_kit::Check::run(&check, &scan).unwrap();
        let [portable] = found.as_slice() else { panic!("expected one observation") };
        assert_eq!(portable.id.as_str(), legacy.id.as_str());
        assert_eq!(portable.severity, legacy.severity);
        assert_eq!(portable.confidence, legacy.confidence);
        assert_eq!(portable.actionability, legacy.actionability);
        assert_eq!(portable.title, legacy.title);
        assert_eq!(portable.summary, legacy.summary);
        assert_eq!(portable.impact, legacy.impact);
        assert_eq!(portable.metrics, legacy.metrics);
        assert_eq!(portable.verify, legacy.verify);
        assert_eq!(portable.caveats, legacy.caveats);
        assert_eq!(portable.fix, legacy.fix);
    }
}
