//! Checks that the demo scans already make report: here, where they start and get worse.

use std::collections::BTreeMap;

use culprit_check_kit::{
    engine_policy::{AnalysisPolicies, EngineAnalysisPolicy},
    query_health::{FailureSource, StatementPolicy},
    recorded_waits::IntervalHistoryPolicy,
    statistics::{StaleStatistics, StatisticsAssessment},
    test_support::{FixtureScan, ScanFixture, assert_reports, findings, findings_prepared, run, severity},
};
use culprit_model::{
    Counter, Fix, Severity,
    catalog::{Setting, StatisticsInfo, TableStat},
    coverage::sources,
    finding::Finding,
    resources::{Replica, ReplicaCondition, ReplicaRole},
    workload::{QueryCosts, StatementTemporaryWork, assessment::StatementMetric},
};

use super::admitted_catalog;
use crate::{
    big_result::BigResultDiagnosis,
    chatty_query::ChattyDiagnosis,
    failing_query::FailureDiagnosis,
    log_volume::LogVolumeDiagnosis,
    planning_time::PlanningTimeDiagnosis,
    replica_lag::{NativeAdvice, ReplicaLagDiagnosis},
    stale_statistics::StaleStatsDiagnosis,
    summary::workload::assess,
    temporary_work::TemporaryWorkDiagnosis,
};

const GB: f64 = 1024.0 * 1024.0 * 1024.0;
const LOOKUP: &str = "SELECT id, total FROM app.orders WHERE customer_id = 7";

/// Policies are declared once per engine for the life of a program, so a test leaks its few bytes.
fn with_owner(fixture: FixtureScan, owner: EngineAnalysisPolicy) -> FixtureScan {
    fixture.with_policies(AnalysisPolicies::new([&*Box::leak(Box::new(owner))]).unwrap())
}

/// A statement that sends `rows` rows a run. The fixture's window is ten days.
fn big_result(runs: f64, rows: f64) -> Vec<Finding> {
    exported(runs, rows, BTreeMap::new(), |_| {})
}

/// The same with the bytes of a row where a plan says them.
fn exported(
    runs: f64,
    rows: f64,
    widths: BTreeMap<usize, f64>,
    change: impl FnOnce(&mut culprit_model::workload::QueryStat),
) -> Vec<Finding> {
    let fixture = ScanFixture::healthy()
        .query("export", LOOKUP, |query| {
            query.executions = runs;
            query.rows = Some(runs * rows);
            change(query);
        })
        .admit();
    findings(&fixture, &BigResultDiagnosis::bind(fixture.contributed(widths)))
}

/// A statement whose `failed` runs out of `runs` ended in an error the source dates to its window.
fn failing(runs: f64, failed: f64) -> Vec<Finding> {
    const ERRORS: StatementPolicy = StatementPolicy {
        failures: Some(FailureSource::WindowedAborts {
            capture: |_| Fix { summary: String::new(), sql: None, cost: None },
        }),
        ..StatementPolicy::EMPTY
    };
    let fixture = ScanFixture::healthy()
        .query("import", LOOKUP, |query| {
            query.executions = runs;
            query.costs = Some(QueryCosts { failed: Some(failed), ..Default::default() });
        })
        .admit();
    let owner = EngineAnalysisPolicy::default_for(fixture.engine().spec().id);
    let fixture = with_owner(fixture, EngineAnalysisPolicy { statements: ERRORS, ..owner });
    findings(&fixture, &FailureDiagnosis::bind(fixture.policies(), |_, _, _, _| unreachable!()))
}

/// A statement planned for `plan_ms` in all beside `run_ms` of running.
fn planning(plan_ms: f64, run_ms: f64) -> Vec<Finding> {
    let fixture = ScanFixture::healthy()
        .query("search", LOOKUP, |query| {
            query.total_time_ms = run_ms;
            query.mean_time_ms = run_ms / query.executions;
            query.costs = Some(QueryCosts { plan_ms: Some(plan_ms), plans: Some(1_000.0), ..Default::default() });
        })
        .admit();
    let check = PlanningTimeDiagnosis::bind(fixture.contributed(BTreeMap::new()), IntervalHistoryPolicy::NONE);
    findings(&fixture, &check)
}

/// A one-row lookup sent `a_day` times a day, beside `others` runs a day of everything else.
fn chatty(a_day: f64, others: f64) -> Vec<Finding> {
    let fixture = ScanFixture::healthy()
        .query("item", LOOKUP, |query| {
            query.executions = a_day * 10.0;
            query.total_time_ms = query.executions * query.mean_time_ms;
            query.rows = Some(query.executions);
        })
        .workload(|workload| workload.total_executions += others * 10.0)
        .admit();
    findings(&fixture, &ChattyDiagnosis::bind(fixture.origin(), fixture.plans(), IntervalHistoryPolicy::NONE))
}

/// A write that logs `gigabytes` a day, `row_bytes` of them a row, and makes `share` of the log.
fn log_volume(gigabytes: f64, row_bytes: f64, share: f64) -> Vec<Finding> {
    let fixture = ScanFixture::healthy()
        .query("import", "UPDATE app.orders SET state = 1 WHERE customer_id = 7", |query| {
            let bytes = gigabytes * GB * 10.0;
            query.rows = Some(bytes / row_bytes);
            query.costs = Some(QueryCosts { log_bytes: Some(bytes), log_share: Some(share), ..Default::default() });
        })
        .admit();
    findings_prepared(&fixture, |fixture| {
        let catalog = admitted_catalog(fixture, 10.0);
        run(fixture, &LogVolumeDiagnosis::bind(fixture.policies(), fixture.plans(), catalog))
    })
}

/// A statement with `share` of the database time that wrote one block to a temporary file.
pub(super) fn spill(share: f64) -> Vec<Finding> {
    let fixture = ScanFixture::healthy()
        .query("report", LOOKUP, |query| {
            query.temporary_work = Some(StatementTemporaryWork::BlockIo {
                source: "fixture-statements".into(),
                bytes_per_block: Some(8_192),
                read_blocks: None,
                written_blocks: Some(Counter::new(1)),
                read_time_ms: None,
                write_time_ms: None,
            });
        })
        .other_work(1_000.0 / share - 1_000.0)
        .admit();
    findings(&fixture, &TemporaryWorkDiagnosis)
}

/// A table of 1,000 rows with `changed` rows since its statistics were updated, on a server that allows `allowed`, read
/// for `read_ms` a day.
fn stale_statistics(changed: f64, allowed: &str, read_ms: f64) -> Vec<Finding> {
    const LIMIT: &str = "autovacuum_analyze_threshold";
    let fixture = ScanFixture::healthy()
        .table("orders", |table| table.modifications_since_analyze = Some(changed))
        // This owner counts the changes of each table. Its statistics only say which there are.
        .unread(sources::STATISTICS)
        .with(|fields| {
            fields.statistics.push(StatisticsInfo {
                schema: "app".into(),
                table: "orders".into(),
                name: "orders".into(),
                last_updated: None,
                rows: None,
                rows_sampled: None,
                modifications: None,
                auto_created: false,
            });
        })
        .setting(LIMIT, allowed)
        .query("lookup", LOOKUP, |query| {
            query.total_time_ms = read_ms * 10.0;
            query.mean_time_ms = query.total_time_ms / query.executions;
        })
        .admit();
    let owner = EngineAnalysisPolicy::default_for(fixture.engine().spec().id);
    let owner = EngineAnalysisPolicy {
        assess_statistics: |catalog| {
            let allowed = Setting::named(catalog.settings, LIMIT).map(|limit| limit.value.parse::<f64>().unwrap());
            let stale = |table: &TableStat| {
                let modifications = table.modifications_since_analyze?;
                (modifications > allowed.unwrap_or(50.0)).then_some(StaleStatistics {
                    schema: table.schema.clone(),
                    table: table.name.clone(),
                    rows: table.rows?,
                    modifications,
                    threshold_assumed: allowed.is_none(),
                    last_updated: None,
                    names: Vec::new(),
                    each: Vec::new(),
                })
            };
            let stale = catalog.tables.iter().filter_map(|table| stale(table)).collect();
            StatisticsAssessment { automatic_updates: false, stale }
        },
        ..owner
    };
    let fixture = with_owner(fixture, owner);
    findings_prepared(&fixture, |fixture| {
        let checked_loads = fixture.contributed(BTreeMap::new());
        let catalog = admitted_catalog(fixture, 10.0);
        run(fixture, &StaleStatsDiagnosis::bind(catalog, fixture.plans(), fixture.policies(), checked_loads))
    })
}

fn replica(change: impl FnOnce(&mut Replica)) -> Vec<Finding> {
    let fixture = ScanFixture::healthy()
        .pressure(|pressure| {
            let mut replica = Replica::new("reporting", ReplicaRole::Replica);
            change(&mut replica);
            pressure.replicas.push(replica);
        })
        .admit();
    findings(&fixture, &ReplicaLagDiagnosis::bind(fixture.engine(), NativeAdvice::default()))
}

#[test]
fn checks_seen_in_the_demo_report() {
    assert_reports("big-result:export", Severity::Medium, big_result(1_000.0, 100_000.0));
    assert_reports("failing-query:import", Severity::High, failing(1_000.0, 100.0));
    assert_reports("planning-time:search", Severity::Medium, planning(600_000.0, 600_000.0));
    assert_reports("chatty-query:item", Severity::Medium, chatty(60_000.0, 0.0));
    assert_reports("log-volume:import", Severity::Medium, log_volume(1.0, 100.0, 0.5));
    assert_reports("temp-spill:report", Severity::Low, spill(1.0));
    assert_reports("stale-stats:app.orders", Severity::Medium, stale_statistics(500.0, "50", 60_000.0));
    assert_reports("replica-lag:reporting", Severity::High, replica(|replica| replica.lag_seconds = Some(600.0)));
}

/// How much a run sends is sure only once the size of a row is known.
#[test]
fn a_large_result_is_surer_with_the_size_of_a_row() {
    use culprit_model::finding::Confidence::{High, Medium};
    let sent = |widths, change: fn(&mut culprit_model::workload::QueryStat)| {
        let finding = exported(1_000.0, 100_000.0, widths, change).remove(0);
        (finding.confidence, finding.title.contains(" returned "))
    };
    assert_eq!(sent(BTreeMap::new(), |_| {}), (Medium, false));
    assert_eq!(sent(BTreeMap::from([(0, 200.0)]), |_| {}), (High, false));
    let stopped: fn(&mut culprit_model::workload::QueryStat) = |query| {
        (query.first_seen, query.last_seen) =
            (Some(ScanFixture::WINDOW_START.into()), Some("2026-10-08T12:00:00Z".into()));
    };
    assert_eq!(sent(BTreeMap::new(), stopped), (Medium, true));
}

/// The first value of each rule that reports, or reports worse, beside the last that doesn't.
#[test]
fn workload_checks_change_their_mind_at_the_stated_values() {
    use Severity::{High, Low, Medium};

    assert_eq!(severity(big_result(19.0, 100_000.0)), None);
    assert_eq!(severity(big_result(20.0, 9_999.0)), None);
    assert_eq!(severity(big_result(20.0, 10_000.0)), Some(Low));
    assert_eq!(severity(big_result(20.0, 99_999.0)), Some(Low));
    assert_eq!(severity(big_result(20.0, 100_000.0)), Some(Medium));
    // A hundred million rows a day, 10,000 at a time.
    assert_eq!(severity(big_result(99_999.0, 10_000.0)), Some(Low));
    assert_eq!(severity(big_result(100_000.0, 10_000.0)), Some(Medium));

    assert_eq!(severity(failing(100.0, 4.0)), None);
    assert_eq!(severity(failing(100.0, 5.0)), Some(Medium));
    assert_eq!(severity(failing(501.0, 5.0)), None);
    assert_eq!(severity(failing(500.0, 5.0)), Some(Low));
    assert_eq!(severity(failing(1_000.0, 19.0)), Some(Low));
    assert_eq!(severity(failing(1_000.0, 20.0)), Some(Medium));
    assert_eq!(severity(failing(1_000.0, 99.0)), Some(Medium));
    assert_eq!(severity(failing(1_000.0, 100.0)), Some(High));
    // A tenth of the runs, but fewer than ten a day.
    assert_eq!(severity(failing(990.0, 99.0)), Some(Medium));

    assert_eq!(severity(planning(4_999.0, 4_999.0)), None);
    assert_eq!(severity(planning(5_000.0, 5_000.0)), Some(Low));
    assert_eq!(severity(planning(5_000.0, 15_001.0)), None);
    assert_eq!(severity(planning(5_000.0, 15_000.0)), Some(Low));
    assert_eq!(severity(planning(599_999.0, 599_999.0)), Some(Low));
    assert_eq!(severity(planning(600_000.0, 600_000.0)), Some(Medium));
    assert_eq!(severity(planning(600_000.0, 600_001.0)), Some(Low));

    assert_eq!(severity(chatty(19_999.0, 0.0)), None);
    assert_eq!(severity(chatty(20_000.0, 0.0)), Some(Low));
    assert_eq!(severity(chatty(20_000.0, 230_001.0)), None);
    assert_eq!(severity(chatty(59_999.0, 0.0)), Some(Low));
    assert_eq!(severity(chatty(60_000.0, 180_000.0)), Some(Medium));
    assert_eq!(severity(chatty(60_000.0, 180_001.0)), Some(Low));

    assert_eq!(severity(replica(|replica| replica.lag_seconds = Some(29.9))), None);
    assert_eq!(severity(replica(|replica| replica.lag_seconds = Some(30.0))), Some(Medium));
    assert_eq!(severity(replica(|replica| replica.lag_seconds = Some(599.9))), Some(Medium));
    assert_eq!(severity(replica(|replica| replica.lag_seconds = Some(600.0))), Some(High));
    assert_eq!(severity(replica(|replica| replica.lag_bytes = Some(GB - 1.0))), None);
    assert_eq!(severity(replica(|replica| replica.lag_bytes = Some(GB))), Some(Medium));
    assert_eq!(severity(replica(|replica| replica.condition = ReplicaCondition::Stopped)), Some(High));
    assert_eq!(severity(replica(|replica| replica.condition = ReplicaCondition::ThreadsStopped)), Some(Low));

    // A share of the log needs a gigabyte a day behind it, a wide row a hundred megabytes.
    assert_eq!(severity(log_volume(1.0, 100.0, 0.29)), None);
    assert_eq!(severity(log_volume(1.0, 100.0, 0.3)), Some(Low));
    assert_eq!(severity(log_volume(1.0, 100.0, 0.49)), Some(Low));
    assert_eq!(severity(log_volume(1.0, 100.0, 0.5)), Some(Medium));
    assert_eq!(severity(log_volume(0.99, 100.0, 0.5)), None);
    assert_eq!(severity(log_volume(0.1, 4_095.0, 0.0)), None);
    assert_eq!(severity(log_volume(0.1, 4_096.0, 0.0)), Some(Low));
    assert_eq!(severity(log_volume(0.1, 8_191.0, 0.0)), Some(Low));
    assert_eq!(severity(log_volume(0.1, 8_192.0, 0.0)), Some(Medium));
    assert_eq!(severity(log_volume(0.097, 8_192.0, 0.0)), None);

    assert_eq!(severity(spill(0.009)), None);
    assert_eq!(severity(spill(0.01)), Some(Low));

    assert_eq!(severity(stale_statistics(499.0, "50", 60_000.0)), Some(Low));
    assert_eq!(severity(stale_statistics(500.0, "50", 59_999.0)), Some(Low));
    assert_eq!(severity(stale_statistics(500.0, "50", 60_000.0)), Some(Medium));
    assert_eq!(severity(stale_statistics(500.0, "500", 60_000.0)), None, "this server allows more");
}

/// Runs in under twenty hours are never said as so many a day.
#[test]
fn runs_are_counted_until_the_window_supports_a_day() {
    let export = |hours: f64| {
        let fixture = ScanFixture::healthy()
            .query("export", "SELECT /*!40001 SQL_NO_CACHE */ id, total FROM app.orders", |query| {
                query.executions = 100.0;
                query.rows = Some(100.0 * 100_000.0);
            })
            .workload(|workload| workload.window_hours = Some(hours))
            .admit();
        let found = findings(&fixture, &BigResultDiagnosis::bind(fixture.contributed(BTreeMap::new())));
        found[0].summary.clone()
    };
    assert!(export(20.0).contains("about 120 times a day"), "{}", export(20.0));
    assert!(export(19.0).contains("100 times in 19 hours"), "{}", export(19.0));

    // Five runs in ten days are said as they came. Under a day no rate is said that this has to replace.
    let said = |hours: f64| {
        let fixture = ScanFixture::healthy()
            .query("report", LOOKUP, |query| query.executions = 5.0)
            .workload(|workload| workload.window_hours = Some(hours))
            .admit();
        let workload = fixture.base().fields().workload.as_ref().unwrap();
        assess(workload, [].iter(), |facts| facts, fixture.engine().spec(), &[]).statements[0].runs_in_words
    };
    assert_eq!((said(240.0), said(10.0)), (true, false));
}

#[test]
fn compilation_leads_a_statement_from_half_its_time() {
    let dominates = |jit_ms: f64| {
        let fixture = ScanFixture::healthy()
            .query("report", LOOKUP, |query| {
                query.total_time_ms = 1_000.0;
                query.costs = Some(QueryCosts { jit_ms: Some(jit_ms), ..Default::default() });
            })
            .admit();
        let workload = fixture.base().fields().workload.as_ref().unwrap();
        let assessed = assess(workload, [].iter(), |facts| facts, fixture.engine().spec(), &[]);
        let jit = assessed.statements[0].signals.iter().find_map(|signal| match signal.detail {
            StatementMetric::Jit { dominates, .. } => Some(dominates),
            _ => None,
        });
        jit.unwrap()
    };
    assert!(dominates(500.0));
    assert!(!dominates(499.0));
}
