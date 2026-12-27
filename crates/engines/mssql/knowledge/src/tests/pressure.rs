use culprit_check_kit::{
    Check, Contributed,
    test_support::{FixtureScan, ScanFixture, assert_reports, counted_for, findings, severity},
    workload_family,
};
use culprit_model::{
    AdviceDisclosure, CounterStart, MeasurementScope, Severity,
    catalog::Setting,
    finding::Finding,
    resources::{DataIoAccounting, LimitUse, ResourceSample, Signal, SignalUnit, signal_id},
    waits::{SignalScope, WaitClass, WaitStat},
    workload::QueryFamily,
};
use culprit_mssql_portable::PROFILE;

use super::healthy;
use crate::{
    activity::waits::SYNC_STATS_WAIT,
    memory_queue::MemoryQueueDiagnosis,
    plan_cache::{PlanCacheCheck, PlanCacheUse},
    pressure_checks::{
        compile_pressure::CompilePressureDiagnosis, sync_stats_refresh::SyncStatsRefreshDiagnosis,
        tier_limit::TierLimitDiagnosis, utilization::signals::refresh,
    },
};

const TEN_DAYS: Option<f64> = Some(ScanFixture::WINDOW_HOURS);
const MINUTE: f64 = 60_000.0;

fn wait(category: Option<WaitClass>, wait_type: Option<&str>, wait_ms: f64) -> WaitStat {
    WaitStat { category, wait_type: wait_type.map(Into::into), wait_ms: Some(wait_ms), tasks: None, mechanism: None }
}

fn asynchronous_updates(value: &str, scope: &str) -> Setting {
    Setting {
        name: "is_auto_update_stats_async_on".into(),
        value: value.into(),
        default_value: None,
        scope: scope.into(),
    }
}

/// A total of the server since its start `hours` ago, which may be unknown.
fn total(key: &str, value: f64, unit: SignalUnit, scope: MeasurementScope, hours: Option<f64>) -> Signal {
    Signal {
        measurement_scope: Some(scope),
        counted_from: hours.and_then(|hours| counted_for(hours, ScanFixture::TAKEN_AT, CounterStart::ServerStart)),
        ..Signal::new(key, "", value, unit, SignalScope::Cumulative)
    }
}

/// Statements waited `wait_ms` for statistics to refresh, in `hours` of counters.
fn waited_for_statistics(wait_ms: f64, hours: Option<f64>, settings: Vec<Setting>) -> FixtureScan {
    healthy()
        .with(|fields| {
            fields.waits.push(wait(None, Some(SYNC_STATS_WAIT), wait_ms));
            fields.settings.extend(settings);
        })
        .pressure(|pressure| {
            let (key, unit) = (signal_id::THREADPOOL_WAIT_MS, SignalUnit::Milliseconds);
            pressure.signals.push(total(key, 0.0, unit, MeasurementScope::Server, hours));
        })
        .admit()
}

fn statistics_waits(wait_ms: f64, hours: Option<f64>, asynchronous: bool) -> Vec<Finding> {
    let setting = asynchronous_updates(&u8::from(asynchronous).to_string(), "database");
    refresh_findings(&waited_for_statistics(wait_ms, hours, vec![setting]))
}

fn refresh_findings(fixture: &FixtureScan) -> Vec<Finding> {
    findings(fixture, &SyncStatsRefreshDiagnosis::bind(fixture.origin()))
}

/// The server compiled for `ratio` of 100 batches, and this database has statements that differ only in a value.
fn compiles(ratio: f64, batches: f64, hours: Option<f64>) -> Vec<Finding> {
    let fixture = healthy()
        .with(|fields| {
            fields.query_families.push(QueryFamily {
                key: "orders-by-id".into(),
                sample: "SELECT total FROM app.orders WHERE id = 7".into(),
                variants: 500.0,
                executions: 500.0,
                total_time_ms: 500.0,
                cached_bytes: None,
                query_ids: Vec::new(),
            });
        })
        .pressure(|pressure| {
            let scope = MeasurementScope::Server;
            pressure.signals.push(total(signal_id::COMPILES_PER_BATCH, ratio, SignalUnit::Percent, scope, hours));
            pressure.signals.push(total(signal_id::BATCH_REQUESTS, batches, SignalUnit::PerSecond, scope, hours));
        })
        .admit();
    findings(&fixture, &CompilePressureDiagnosis)
}

fn memory_queue(fixture: &FixtureScan) -> Vec<Finding> {
    findings(fixture, &MemoryQueueDiagnosis::bind(fixture.contributed(None)))
}

/// Queries of this database that waited for a memory grant when the scan ran.
fn waiting_grants(queries: f64) -> Vec<Finding> {
    let mut signal = Signal::new(signal_id::MEMORY_GRANTS_PENDING, "", queries, SignalUnit::Count, SignalScope::Now);
    signal.measurement_scope = Some(MeasurementScope::Database);
    memory_queue(&healthy().pressure(|pressure| pressure.signals.push(signal)).admit())
}

/// The window's statements waited `an_hour` for memory, `share` of all their waiting.
fn memory_waits(an_hour: f64, share: f64) -> Vec<Finding> {
    let memory = an_hour * ScanFixture::WINDOW_HOURS;
    let waits = [wait(Some(WaitClass::Memory), None, memory), wait(None, None, memory / share - memory)];
    let fixture = healthy()
        .query("orders", "SELECT * FROM app.orders ORDER BY total", |query| query.waits = waits.to_vec())
        .with(|fields| fields.waits = waits.to_vec())
        .admit();
    memory_queue(&fixture)
}

/// Samples taken every 15 seconds, `at_limit` of them with the processor at its cap.
fn cpu_samples(at_limit: usize, samples: usize) -> Vec<ResourceSample<()>> {
    let samples = (0..samples).map(|sample| ResourceSample {
        measurement: (),
        data_io_accounting: DataIoAccounting::Unknown,
        at: format!("2026-10-11T11:{:02}:{:02}Z", sample / 4, sample % 4 * 15),
        cpu_pct: Some(if sample < at_limit { 95.0 } else { 94.0 }),
        data_io_pct: None,
        log_write_pct: None,
        memory_pct: None,
        workers_pct: None,
    });
    samples.collect()
}

fn cpu_at_its_cap(at_limit: usize, samples: usize) -> Vec<Finding> {
    let samples = cpu_samples(at_limit, samples);
    findings(&healthy().with(|fields| fields.resources = samples).admit(), &TierLimitDiagnosis)
}

/// The app draws its line there and says this share, instead of working out its own.
#[test]
fn a_capped_resource_says_how_often_it_was_at_its_limit() {
    let samples = cpu_samples(30, 120);
    let mut signals = Vec::new();
    refresh(&samples, &samples[119].at, None, &mut signals);
    let [cpu] = &signals[..] else { panic!("only the processor was measured") };
    assert_eq!(cpu.limit, Some(LimitUse { from: 95.0, share: 0.25 }));
}

#[test]
fn pressure_checks_report() {
    assert_reports("sync-stats-refresh:server", Severity::High, statistics_waits(14_400_000.0, TEN_DAYS, false));
    assert_reports("compile-pressure:server", Severity::Low, compiles(40.0, 50.0, TEN_DAYS));
    assert_reports("memory-queue:server", Severity::Medium, waiting_grants(5.0));
    assert_reports("tier-limit:cpu", Severity::High, cpu_at_its_cap(60, 120));
}

/// The first value of each rule that reports, or reports worse, beside the last that doesn't.
#[test]
fn pressure_checks_change_their_mind_at_the_stated_values() {
    use Severity::{High, Low, Medium};

    assert_eq!(severity(statistics_waits(4_999.0, Some(1.0), true)), None);
    assert_eq!(severity(statistics_waits(5_000.0, Some(1.0), true)), Some(Low));
    assert_eq!(severity(statistics_waits(239_999.0, TEN_DAYS, true)), None);
    assert_eq!(severity(statistics_waits(240_000.0, TEN_DAYS, true)), Some(Low));
    assert_eq!(severity(statistics_waits(2_400_000.0, TEN_DAYS, true)), Some(Medium));
    assert_eq!(severity(statistics_waits(240_000.0, TEN_DAYS, false)), Some(Medium));
    assert_eq!(severity(statistics_waits(14_399_999.0, TEN_DAYS, false)), Some(Medium));
    assert_eq!(severity(statistics_waits(14_400_000.0, TEN_DAYS, false)), Some(High));
    assert_eq!(severity(statistics_waits(10_000.0, Some(720.0), false)), None, "ten seconds in a month");
    for asynchronous in [true, false] {
        let undated = statistics_waits(14_400_000.0, None, asynchronous);
        assert_eq!(severity(undated), Some(Low), "any amount could be small over a period nobody knows");
    }

    assert_eq!(severity(compiles(14.9, 5.0, TEN_DAYS)), None);
    assert_eq!(severity(compiles(15.0, 4.9, TEN_DAYS)), None);
    assert_eq!(severity(compiles(15.0, 5.0, TEN_DAYS)), Some(Low));
    assert_eq!(severity(compiles(15.0, 5.0, None)), None);

    assert_eq!(severity(waiting_grants(0.0)), None);
    assert_eq!(severity(waiting_grants(1.0)), Some(Low));
    assert_eq!(severity(waiting_grants(4.0)), Some(Low));
    assert_eq!(severity(waiting_grants(5.0)), Some(Medium));
    assert_eq!(severity(memory_waits(MINUTE, 0.04)), None);
    assert_eq!(severity(memory_waits(MINUTE - 1.0, 0.5)), None);
    assert_eq!(severity(memory_waits(MINUTE, 0.5)), Some(Medium));
    assert_eq!(severity(memory_waits(10.0 * MINUTE, 0.1)), Some(Medium));
    assert_eq!(severity(memory_waits(10.0 * MINUTE, 0.25)), Some(High));

    assert_eq!(severity(cpu_at_its_cap(119, 119)), None, "less than half an hour");
    assert_eq!(severity(cpu_at_its_cap(11, 120)), None);
    assert_eq!(severity(cpu_at_its_cap(12, 120)), Some(Medium));
    assert_eq!(severity(cpu_at_its_cap(35, 120)), Some(Medium));
    assert_eq!(severity(cpu_at_its_cap(36, 120)), Some(High));
}

/// SQL Server can keep the statement running and refresh the statistics beside it. The advice says so only where the
/// database itself says that this is off.
#[test]
fn only_a_known_setting_of_this_database_gets_the_statement_that_changes_it() {
    let advised = |settings: Vec<Setting>| {
        let found = refresh_findings(&waited_for_statistics(120_000.0, Some(1.5), settings));
        let [finding] = &found[..] else { panic!("one finding, not {}", found.len()) };
        let off = finding.summary.contains(" is OFF");
        let sql = finding.fix.as_ref().unwrap().sql.as_ref();
        let sql = sql.map(|sql| sql.render(AdviceDisclosure::Granted, PROFILE.dialect(), PROFILE.grammar()).unwrap());
        assert_eq!(off, sql.is_some(), "the text and the statement say the same");
        (finding.severity, sql)
    };
    let (severity, sql) = advised(vec![asynchronous_updates("0", "database")]);
    assert_eq!(severity, Severity::High);
    assert!(sql.unwrap().contains("SET AUTO_UPDATE_STATISTICS_ASYNC ON;"));

    let disputed = || vec![asynchronous_updates("0", "database"), asynchronous_updates("1", "database")];
    let unknown = [
        vec![],
        vec![asynchronous_updates("unknown", "database")],
        vec![asynchronous_updates("", "database")],
        vec![asynchronous_updates("1", "database")],
        vec![asynchronous_updates("0", "server")],
        disputed(),
        disputed().into_iter().rev().collect(),
    ];
    for settings in unknown {
        assert_eq!(advised(settings), (Severity::Medium, None));
    }
}

#[test]
fn waits_of_one_scan_say_nothing_about_another() {
    let fixture = waited_for_statistics(120_000.0, Some(1.5), vec![asynchronous_updates("0", "database")]);
    let check = SyncStatsRefreshDiagnosis::bind(fixture.origin());
    assert_eq!(check.run(&fixture.scan()).unwrap().listed.len(), 1);
    let another = healthy().with(|fields| fields.id = "00000000-0000-0000-0000-000000000002".into()).admit();
    assert!(check.run(&another.scan()).is_err());
}

/// Plans that were looked up once hold `single_use` MB of a cache of `total` MB.
fn plans_used_once(single_use: f64, total: f64) -> Vec<Finding> {
    const MB: f64 = 1024.0 * 1024.0;
    let cache = PlanCacheUse {
        single_use_plans: 9_000.0,
        single_use_bytes: single_use * MB,
        total_plans: 10_000.0,
        total_bytes: total * MB,
    };
    let fixture = healthy().admit();
    let cache = Contributed::new(fixture.origin(), &cache);
    findings(&fixture, &PlanCacheCheck::bind(cache, &workload_family::DECLARATION))
}

#[test]
fn plans_that_were_used_once_count_when_they_hold_much_memory_and_much_of_the_cache() {
    let reports = |found, severity| assert_reports("query-family:plan-cache", severity, found);
    reports(plans_used_once(256.0, 1024.0), Severity::Low);
    reports(plans_used_once(512.0, 1024.0), Severity::Medium);
    assert!(plans_used_once(255.0, 512.0).is_empty(), "too little memory, though it is half of the cache");
    assert!(plans_used_once(256.0, 1025.0).is_empty(), "less than a quarter of the cache");
    assert!(plans_used_once(0.0, 0.0).is_empty(), "an empty cache");
}
