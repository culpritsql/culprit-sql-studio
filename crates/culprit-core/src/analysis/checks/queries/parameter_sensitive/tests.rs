use super::{Finding, run};
use crate::analysis::support::tests::sample;
use crate::{PlanVariant, QueryStat, SnapshotDraft as Snapshot};
use culprit_model::finding::Actionability;
use culprit_model::workload::{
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
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    let workload = snapshot.workload.as_mut().unwrap();
    workload.total_time_ms = query.total_time_ms;
    workload.queries = vec![query];
    snapshot
}
fn evaluate(snapshot: &Snapshot) -> Vec<Finding> {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let source = crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap();
    let inputs = crate::analysis::portable::ScanInputs::new(source).unwrap();
    let contributions = culprit_check_kit::Contributions::default();
    run(&crate::analysis::checks::context::CheckContext::new(source, &inputs.scan(&contributions).unwrap()).unwrap())
        .unwrap()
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

fn logged_tail(engine: culprit_model::EngineId, settings: Vec<culprit_model::catalog::Setting>) -> Finding {
    let mut snapshot = crate::analysis::waits::snapshot_with(engine);
    let query = histogram();
    let workload = snapshot.workload.as_mut().unwrap();
    workload.kind = Some(culprit_model::WorkloadKind::SlowLog);
    workload.total_time_ms = query.total_time_ms;
    workload.queries = vec![query];
    snapshot.settings = settings;
    let [finding]: [Finding; 1] = evaluate(&snapshot).try_into().unwrap();
    finding
}

#[test]
fn a_logged_tail_needs_one_trusted_server_threshold_from_its_own_engine() {
    use culprit_model::catalog::Setting;
    use culprit_portable_roster::engine_ids::{MYSQL, POSTGRES};

    let threshold =
        Setting { name: "LONG_QUERY_TIME".into(), value: " 0.1 ".into(), default_value: None, scope: "server".into() };
    let current = culprit_model::t!(
        "check.parameter_sensitive.source.log_kept_over",
        threshold = culprit_model::format::duration(100.0)
    );
    let unspecified = culprit_model::t!("check.parameter_sensitive.source.log_kept");
    assert!(logged_tail(MYSQL, vec![threshold.clone()]).summary.contains(&current));
    let competing = Setting { name: "long_query_time".into(), value: "1".into(), ..threshold.clone() };
    for (engine, settings) in [
        (POSTGRES, vec![threshold.clone()]),
        (MYSQL, vec![]),
        (MYSQL, vec![threshold.clone(), competing.clone()]),
        (MYSQL, vec![competing, threshold.clone()]),
        (MYSQL, vec![Setting { scope: "database".into(), ..threshold.clone() }]),
        (MYSQL, vec![Setting { value: "unknown".into(), ..threshold }]),
    ] {
        let finding = logged_tail(engine, settings);
        assert!(finding.summary.contains(&unspecified), "{}", finding.summary);
        assert!(!finding.summary.contains(&current));
    }
}

#[test]
fn the_same_typed_distribution_remains_an_observation_on_every_engine() {
    let fixtures = [
        include_str!("../../../../../../../fixtures/mssql-demo.json"),
        include_str!("../../../../../../../fixtures/postgres-demo.json"),
        include_str!("../../../../../../../fixtures/yugabyte-demo.json"),
        include_str!("../../../../../../../fixtures/mysql-demo.json"),
        include_str!("../../../../../../../fixtures/sqlite-demo.json"),
        include_str!("../../../../../../../fixtures/clickhouse-demo.json"),
    ];
    for fixture in fixtures {
        let mut snapshot: Snapshot = serde_json::from_str(fixture).unwrap();
        let workload = snapshot.workload.as_mut().unwrap();
        let query = histogram();
        workload.total_time_ms = query.total_time_ms;
        workload.queries = vec![query];
        let findings = evaluate(&snapshot);
        assert_eq!(findings.len(), 1, "{:?}", snapshot.server.engine);
        assert_eq!(findings[0].actionability, Actionability::Information);
        assert!(findings[0].fix.as_ref().unwrap().sql.is_none());
    }
}

#[test]
fn registered_runtime_variation_preserves_typed_facts_on_replay() {
    use crate::retained_synthesis::report_parts::{ReportInput, ReportPartsBuilder};
    use crate::synthesis_report::RetainedReportParts;

    for query in [query(), histogram()] {
        let snapshot = snapshot(query);
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        let contributions = culprit_check_kit::Contributions::default();
        let pipeline = crate::analysis::Pipeline::builtin();
        let live = pipeline.run_with_contributions(snapshot.clone(), &roster, owner, &contributions).unwrap();
        let replay = culprit_protocol::assemble_report::<RetainedReportParts, _>(
            ReportInput { snapshot, roster: &roster, owner, contributions: &contributions },
            |input| pipeline.build(input),
        )
        .unwrap();
        let select =
            |report: crate::Report| report.findings.into_iter().find(|f| f.check == "parameter-sensitive").unwrap();
        let observed = select(live);
        assert!(observed.facts.runtime_variation.is_some());
        assert!(observed.facts.focuses_plan_view);
        assert!(observed.fix.as_ref().unwrap().sql.is_none());
        assert_eq!(serde_json::to_value(observed).unwrap(), serde_json::to_value(select(replay)).unwrap());
    }
}
