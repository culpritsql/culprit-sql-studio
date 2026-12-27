use culprit_check_kit::{
    engine_policy::PlanAnalysisPolicy,
    lock_advice::LockHolder,
    recorded_waits::{IntervalHistoryPolicy, WaitSource},
    test_support::{
        FixtureScan, ScanFixture, assert_reports, findings, findings_prepared, plan_of, profile, run, severity, step,
    },
    workload_family::FamilyPolicy,
};
use culprit_model::{
    Counter, Profile, Severity,
    finding::Finding,
    key,
    plan::{NodeKind, PortablePlan},
    profile::{ConnectValues, ConnectionDisplay, ConnectionProfile},
    statement_metrics::ReadUnit,
    t,
    waits::{WaitClass, WaitStat},
    workload::{
        PlanVariant, QueryFamily, QueryStat, QueryTrend, RequestEvidence, RuntimeDistribution, RuntimeDuration,
        RuntimeHistogramBucket, Spread, Timeline, TimelineSource,
    },
};

use super::admitted_catalog;
use crate::{
    heavy_query::{HeavyDiagnosis, Observations, StatementPlan, idle_time},
    large_rows::LargeRowsDiagnosis,
    network_wait::NetworkWaitDiagnosis,
    query_family::QueryFamilyDiagnosis,
    repeated_request::RepeatedRequestDiagnosis,
    runtime_variation::ParameterSensitiveDiagnosis,
    unstable_query::UnstableDiagnosis,
};

const MINUTE: f64 = 60_000.0;
const GB: f64 = 1024.0 * 1024.0 * 1024.0;

/// The check reads no plan, so it has only the statement's counters to go by.
struct CountersOnly;

impl Observations for CountersOnly {
    fn plan(&self, _: usize) -> Option<StatementPlan> {
        None
    }
    fn rules(&self) -> &'static PlanAnalysisPolicy {
        &PlanAnalysisPolicy::DEFAULT
    }
    fn permits_table(&self, _: &str, _: &str) -> bool {
        true
    }
    fn lock_holder(&self, _: usize) -> LockHolder {
        unreachable!("the statement waits for no lock")
    }
}

/// A statement that ran for `a_day` milliseconds a day, which is `share` of the database's time.
fn heavy(a_day: f64, share: f64) -> Vec<Finding> {
    heavy_runs(100.0, a_day, share)
}

fn heavy_runs(runs_a_day: f64, a_day: f64, share: f64) -> Vec<Finding> {
    let total = a_day * 10.0;
    let fixture = ScanFixture::healthy()
        .query("orders", "SELECT id, total FROM app.orders WHERE customer_id = 7", |query| {
            query.executions = runs_a_day * 10.0;
            query.total_time_ms = total;
            query.mean_time_ms = total / query.executions;
        })
        .other_work(total / share - total)
        .admit();
    heavy_of(&fixture)
}

fn heavy_of(fixture: &FixtureScan) -> Vec<Finding> {
    findings_prepared(fixture, |fixture| {
        let (catalog, history) = (admitted_catalog(fixture, 10.0), IntervalHistoryPolicy::NONE);
        run(fixture, &HeavyDiagnosis::bind(fixture.plans(), catalog, Box::new(CountersOnly), history))
    })
}

/// A statement that waited `wait` of its `total` milliseconds a day for its client, with `share` of the database's time.
fn network(total: f64, wait: f64, share: f64) -> Vec<Finding> {
    let fixture = ScanFixture::healthy()
        .query("export", "SELECT id, body FROM app.documents", |query| {
            query.total_time_ms = total * 10.0;
            query.waits = vec![WaitStat {
                mechanism: None,
                category: Some(WaitClass::Network),
                wait_type: None,
                wait_ms: Some(wait * 10.0),
                tasks: None,
            }];
        })
        .other_work((total / share - total) * 10.0)
        .admit();
    findings(&fixture, &NetworkWaitDiagnosis)
}

pub(crate) fn plan(id: &str, executions: f64, mean_time_ms: f64) -> PlanVariant {
    PlanVariant {
        native_identity: None,
        id: id.into(),
        executions,
        total_time_ms: executions * mean_time_ms,
        mean_time_ms,
        first_seen: None,
        last_seen: None,
        is_forced: None,
        min_time_ms: None,
        max_time_ms: None,
        stddev_time_ms: None,
        compiled: None,
        cpu_time_ms: None,
        logical_reads: None,
        page_server_reads: None,
    }
}

/// A statement whose two plans average 1 ms and `slow_ms`, the slow one for `slow_runs` of 1,000 runs.
fn two_plans(slow_ms: f64, slow_runs: f64) -> Vec<Finding> {
    two_plans_in(1_000.0, slow_ms, slow_runs)
}

fn two_plans_in(runs: f64, slow_ms: f64, slow_runs: f64) -> Vec<Finding> {
    let fixture = ScanFixture::healthy()
        .query("search", "SELECT id FROM app.orders WHERE region = @region", |query| {
            query.executions = runs;
            query.plans = vec![plan("fast", runs - slow_runs, 1.0), plan("slow", slow_runs, slow_ms)];
            query.total_time_ms = query.plans.iter().map(|plan| plan.total_time_ms).sum();
            query.mean_time_ms = query.total_time_ms / query.executions;
        })
        .admit();
    parameter_sensitive(&fixture)
}

pub(crate) fn parameter_sensitive(fixture: &FixtureScan) -> Vec<Finding> {
    findings_prepared(fixture, |fixture| {
        run(fixture, &ParameterSensitiveDiagnosis::bind(fixture.base(), fixture.policies(), |_| Ok(None)))
    })
}

/// Runs of one statement, counted by how long they took: from so many milliseconds, to so many, how many runs.
fn run_times(buckets: &[(f64, f64, u64)]) -> Vec<Finding> {
    let buckets = buckets.iter().map(|&(from, to, runs)| RuntimeHistogramBucket {
        lower: RuntimeDuration::Milliseconds { value: from },
        upper: RuntimeDuration::Milliseconds { value: to },
        samples: Counter::new(runs),
    });
    let distribution = RuntimeDistribution::native_histogram("fixture.run_times", buckets.collect());
    let fixture = ScanFixture::healthy()
        .query("search", "SELECT id FROM app.orders WHERE region = @region", |query| {
            query.spread = Some(Spread { distributions: vec![distribution], ..Default::default() });
        })
        .admit();
    parameter_sensitive(&fixture)
}

/// `copies` of one statement that differ in their literals.
fn copies(copies: f64) -> Vec<Finding> {
    let fixture = ScanFixture::healthy()
        .query("seven", "SELECT total FROM app.orders WHERE id = 7", |_| {})
        .query("eight", "SELECT total FROM app.orders WHERE id = 8", |_| {})
        .other_work(100.0 * MINUTE)
        .with(|fields| {
            fields.query_families.push(QueryFamily {
                key: "orders-by-id".into(),
                sample: "SELECT total FROM app.orders WHERE id = 7".into(),
                variants: copies,
                executions: copies,
                total_time_ms: copies,
                cached_bytes: None,
                query_ids: vec!["seven".into(), "eight".into()],
            });
        })
        .admit();
    findings(&fixture, &QueryFamilyDiagnosis::new(FamilyPolicy::OBSERVED_ONLY))
}

/// A statement that `requests` requests each sent `calls` times.
fn repeated(requests: u32, calls: u32) -> Vec<Finding> {
    repeated_on(&profile::PROFILE, requests, calls)
}

fn repeated_on(engine: &'static Profile, requests: u32, calls: u32) -> Vec<Finding> {
    let fixture = ScanFixture::of(engine)
        .query("item", "SELECT name FROM app.items WHERE id = 7", |query| {
            query.requests = Some(RequestEvidence {
                requests: 10,
                repeated_requests: requests,
                most_calls: calls,
                sample_truncated: false,
            });
        })
        .admit();
    findings(&fixture, &RepeatedRequestDiagnosis)
}

/// An application that opens the file itself pays for no network, so fewer calls save less there.
#[test]
fn only_a_database_in_a_file_is_said_to_need_no_network() {
    static SERVED: ConnectionProfile = ConnectionProfile {
        connect: ConnectValues { file: None, ..profile::PROFILE.connection.connect },
        display: ConnectionDisplay::STANDARD,
        connection_security: None,
        ..*profile::PROFILE.connection
    };
    static SERVER: Profile = Profile { connection: &SERVED, ..profile::PROFILE };
    let fix = |engine| repeated_on(engine, 5, 20).remove(0).fix.unwrap().summary;
    let shared = t!("check.repeated_request.fix");
    assert_eq!(fix(&SERVER), shared);
    assert_eq!(fix(&profile::PROFILE), format!("{shared} {}", t!("check.repeated_request.fix.file")));
}

/// 100,000 runs of 1 ms, of which `slow` took two seconds.
fn slow_runs(slow: f64) -> Vec<Finding> {
    slow_runs_of("SELECT total FROM app.orders WHERE id = 7", None, slow)
}

fn slow_runs_of(text: &str, plan: Option<PortablePlan>, slow: f64) -> Vec<Finding> {
    let scan = ScanFixture::healthy()
        .table("orders", |_| {})
        .query("report", text, |query| {
            query.plan = plan;
            recorded_durations(query, 100_000.0, slow);
        })
        .admit();
    unstable(&scan)
}

/// Every execution finished in one millisecond except the `slow` executions that took two seconds.
pub(crate) fn recorded_durations(query: &mut QueryStat, runs: f64, slow: f64) {
    let slow_ms = 2_000.0;
    query.executions = runs;
    query.total_time_ms = (runs - slow) + slow * slow_ms;
    query.mean_time_ms = query.total_time_ms / runs;
    query.max_time_ms = Some(slow_ms);
    let mean = query.mean_time_ms;
    let squares = (runs - slow) * (1.0 - mean).powi(2) + slow * (slow_ms - mean).powi(2);
    query.stddev_time_ms = Some((squares / runs).sqrt());
}

pub(crate) fn unstable(fixture: &FixtureScan) -> Vec<Finding> {
    let plans = fixture.base().queries().iter().enumerate();
    let owners = plans.filter_map(|(position, query)| Some((position, query.plan.as_ref()?.engine.clone()))).collect();
    // The source kept what each interval waited for, so slow runs too rare to catch can be looked up.
    let history = IntervalHistoryPolicy {
        prefers_interval_waits_fix: true,
        unstable_waits_fix_key: Some(key!("check.unstable_query.fix.watch")),
        ..IntervalHistoryPolicy::NONE
    };
    let check = UnstableDiagnosis::bind(
        fixture.contributed(owners),
        |_, _, _, _| LockHolder { lead: String::new(), sql: None },
        None,
        history,
    );
    findings(fixture, &check)
}

fn documents() -> Vec<Finding> {
    let fixture = ScanFixture::healthy()
        .table("documents", |table| {
            table.rows = Some(32.0 * 1024.0);
            table.data_bytes = Some(GB);
            table.in_row_bytes = Some(0.1 * GB);
            table.lob_bytes = Some(0.9 * GB);
        })
        .admit();
    findings(&fixture, &LargeRowsDiagnosis::bind(fixture.origin(), fixture.plans(), fixture.policies()))
}

#[test]
fn query_checks_report() {
    assert_reports("heavy-query:orders", Severity::High, heavy(10.0 * MINUTE, 0.2));
    assert_reports("large-rows:app.documents", Severity::Low, documents());
    assert_reports("network-wait:export", Severity::High, network(10.0 * MINUTE, 10.0 * MINUTE, 1.0));
    assert_reports("parameter-sensitive:search", Severity::Low, two_plans(100.0, 100.0));
    assert_reports("query-family:orders-by-id", Severity::Medium, copies(1_000.0));
    assert_reports("repeated-request:item", Severity::Low, repeated(3, 10));
    assert_reports("unstable-query:report", Severity::Medium, slow_runs(1_000.0));
}

/// The first value of each rule that reports, or reports worse, beside the last that doesn't.
#[test]
fn query_checks_change_their_mind_at_the_stated_values() {
    use Severity::{High, Low, Medium};

    assert_eq!(severity(heavy(10.0 * MINUTE, 0.049)), None);
    assert_eq!(severity(heavy(10.0 * MINUTE, 0.05)), Some(Medium));
    assert_eq!(severity(heavy(10.0 * MINUTE, 0.149)), Some(Medium));
    assert_eq!(severity(heavy(10.0 * MINUTE, 0.151)), Some(High));
    assert_eq!(severity(heavy(9.9 * MINUTE, 1.0)), Some(Medium));
    assert_eq!(severity(heavy(0.9 * MINUTE, 1.0)), Some(Low));

    assert_eq!(severity(network(10.0 * MINUTE, 2.4 * MINUTE, 1.0)), None);
    assert_eq!(severity(network(10.0 * MINUTE, 2.5 * MINUTE, 1.0)), Some(Medium));
    assert_eq!(severity(network(10.0 * MINUTE, 9.9 * MINUTE, 1.0)), Some(Medium));
    assert_eq!(severity(network(10.0 * MINUTE, 10.0 * MINUTE, 1.0)), Some(High));
    assert_eq!(severity(network(MINUTE, 0.9 * MINUTE, 1.0)), Some(Low));
    assert_eq!(severity(network(10.0 * MINUTE, 10.0 * MINUTE, 0.0099)), None);
    assert_eq!(severity(network(10.0 * MINUTE, 10.0 * MINUTE, 0.0101)), Some(Low));

    assert_eq!(severity(two_plans(5.9, 100.0)), None);
    assert_eq!(severity(two_plans(6.0, 100.0)), Some(Low));
    assert_eq!(severity(two_plans(6.0, 9.0)), None);
    assert_eq!(severity(two_plans(6.0, 10.0)), Some(Low));
    assert_eq!(severity(two_plans_in(49.0, 6.0, 10.0)), None);
    assert_eq!(severity(two_plans_in(50.0, 6.0, 10.0)), Some(Low));

    // The slowest runs take ten times a typical one and a fifth of a second, and there are three of them in fifty.
    assert_eq!(severity(run_times(&[(0.0, 1.0, 46), (200.0, 300.0, 3)])), None);
    assert_eq!(severity(run_times(&[(0.0, 1.0, 47), (200.0, 300.0, 3)])), Some(Low));
    assert_eq!(severity(run_times(&[(0.0, 1.0, 48), (200.0, 300.0, 2)])), None);
    assert_eq!(severity(run_times(&[(0.0, 1.0, 47), (199.0, 300.0, 3)])), None);
    assert_eq!(severity(run_times(&[(0.0, 20.0, 47), (200.0, 300.0, 3)])), Some(Low));
    assert_eq!(severity(run_times(&[(0.0, 21.0, 47), (200.0, 300.0, 3)])), None);
    // Beside runs too short to time, half a millisecond is already slow.
    assert_eq!(severity(run_times(&[(0.0, 0.01, 47), (0.5, 0.6, 2), (200.0, 300.0, 1)])), Some(Low));
    assert_eq!(severity(run_times(&[(0.0, 0.01, 47), (0.4, 0.5, 2), (200.0, 300.0, 1)])), None);

    assert_eq!(severity(copies(19.0)), None);
    assert_eq!(severity(copies(20.0)), Some(Low));
    assert_eq!(severity(copies(999.0)), Some(Low));
    assert_eq!(severity(copies(1_000.0)), Some(Medium));

    assert_eq!(severity(repeated(2, 10)), None);
    assert_eq!(severity(repeated(3, 9)), None);
    assert_eq!(severity(repeated(3, 10)), Some(Low));

    // Two slow runs may be one incident; three are how the statement runs.
    assert_eq!(severity(slow_runs(2.0)), None);
    assert_eq!(severity(slow_runs(20.0)), Some(Low));
}

/// Fast runs cost by their number from 100,000 a day. Fewer or slower ones cost by what each does.
#[test]
fn a_statement_is_told_to_run_less_only_when_its_runs_are_many_and_fast() {
    let fix = |runs_a_day: f64, mean_ms: f64| {
        let found = heavy_runs(runs_a_day, runs_a_day * mean_ms, 1.0);
        let [finding] = found.as_slice() else { panic!("{} findings", found.len()) };
        finding.fix.as_ref().unwrap().summary.contains("needs every run")
    };
    assert!(fix(100_000.0, 4.9));
    assert!(!fix(99_999.0, 4.9));
    assert!(!fix(100_000.0, 5.0));
}

/// The ten days have 240 hours: with fewer slow runs than that, watching for an hour is likely to show none.
#[test]
fn slow_runs_are_watched_for_only_when_they_come_every_hour() {
    let too_few = |slow: f64| {
        let insert = plan_of(profile::ID, step(NodeKind::Modify, 1.0), "app", "orders");
        let found = slow_runs_of("INSERT INTO app.orders (total) VALUES (@total)", Some(insert), slow);
        found[0].fix.as_ref().unwrap().summary.contains("too few to count on catching one")
    };
    assert!(too_few(239.0));
    assert!(!too_few(240.0));
}

/// A statement the source began to count days ago has a small share of a long window. What the last scans measured is
/// said first where half its runs came in them and they show more of it.
#[test]
fn a_recent_statement_is_told_by_what_the_scans_measured() {
    let recent = |runs: f64, others: f64| {
        let fixture = ScanFixture::healthy()
            .query("orders", "SELECT id, total FROM app.orders WHERE customer_id = 7", |query| {
                query.executions = 1_000.0;
                query.mean_time_ms = 1_000.0;
                query.total_time_ms = 1_000_000.0;
                query.trend = Some(QueryTrend {
                    time_ms: vec![Some(runs * 1_000.0)],
                    executions: vec![Some(runs)],
                    ..Default::default()
                });
            })
            .other_work(9_000_000.0)
            .workload(|workload| {
                workload.windowed = false;
                workload.timeline = Some(Timeline {
                    source: TimelineSource::Scans,
                    starts: vec!["2026-10-10T12:00:00Z".into()],
                    end: ScanFixture::TAKEN_AT.into(),
                    time_ms: vec![Some(runs * 1_000.0 + others)],
                    executions: vec![Some(runs + 1.0)],
                    unknown: None,
                });
            })
            .admit();
        heavy_of(&fixture)[0].summary.starts_with("Its entry in ")
    };
    assert!(recent(500.0, 500_000.0));
    assert!(!recent(499.0, 500_000.0));
    // A tenth of the scans' time is no more than its tenth of the whole window.
    assert!(!recent(500.0, 4_500_000.0));
}

/// Half of a statement's time in lock waits explains it. Under that, its other counters have to.
#[test]
fn lock_waits_explain_a_statement_from_half_its_time() {
    let explained = |share: f64| {
        let fixture = ScanFixture::healthy()
            .query("orders", "SELECT id, total FROM app.orders WHERE customer_id = 7", |query| {
                query.total_time_ms = query.executions * 1_000.0;
                query.mean_time_ms = 1_000.0;
                query.spread = Some(Spread { lock_ms: Some(query.total_time_ms * share), ..Default::default() });
            })
            .admit();
        let query = &fixture.base().fields().workload.as_ref().unwrap().queries[0];
        idle_time(WaitSource::Engine, query, ReadUnit::RowsRead).is_some()
    };
    assert!(explained(0.5));
    assert!(!explained(0.49));
}

/// The service's limit on the log rate is named, and changes nothing else: committing less often doesn't raise it.
#[test]
fn a_statement_held_back_by_the_log_rate_limit_says_so_and_nothing_about_commits() {
    let write = |wait: Option<(Option<&str>, f64)>| {
        let fixture = ScanFixture::healthy()
            .query("orders", "UPDATE app.orders SET total = 7 WHERE customer_id = 7", |query| {
                query.total_time_ms = 100.0 * MINUTE;
                query.cpu_time_ms = Some(MINUTE);
                query.waits.extend(wait.map(|(native, share)| WaitStat {
                    mechanism: None,
                    category: WaitClass::from_label("Log Rate Governor"),
                    wait_type: native.map(Into::into),
                    wait_ms: Some(query.total_time_ms * share),
                    tasks: None,
                }));
            })
            .admit();
        heavy_of(&fixture).remove(0)
    };
    let without = write(None);
    for (native, name) in [(Some("Log Rate Governor"), "Log Rate Governor"), (None, "Log-rate governance")] {
        let mut found = write(Some((native, 0.5)));
        let named = format!("of waiting ({name}) for this statement.");
        assert!(found.summary.contains(&named), "{}", found.summary);
        found.summary.clone_from(&without.summary);
        found.facts.messages.summary.clone_from(&without.facts.messages.summary);
        assert_eq!(serde_json::to_value(&found).unwrap(), serde_json::to_value(&without).unwrap());
        assert_eq!(write(Some((native, 0.49))).summary, without.summary);
    }
}

/// A thousand rows read for each one returned is what the title says. Below that it says what the statement costs.
#[test]
fn a_title_names_the_reads_from_a_thousand_a_row() {
    let title = |reads: f64| {
        let fixture = ScanFixture::healthy()
            .query("orders", "SELECT id, total FROM app.orders WHERE customer_id = 7", |query| {
                query.total_time_ms = 10.0 * MINUTE;
                query.rows = Some(query.executions * 10.0);
                query.logical_reads = Some(query.executions * 10.0 * reads);
            })
            .admit();
        heavy_of(&fixture)[0].title.clone()
    };
    assert!(title(1_000.0).contains("for every row it returns"), "{}", title(1_000.0));
    assert!(!title(999.0).contains("for every row it returns"), "{}", title(999.0));
}
