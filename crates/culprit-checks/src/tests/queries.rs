use std::collections::BTreeMap;

use culprit_check_kit::{
    engine_policy::PlanAnalysisPolicy, lock_advice::LockHolder, recorded_waits::IntervalHistoryPolicy,
    test_support::ScanFixture, workload_family::FamilyPolicy,
};
use culprit_model::{
    Severity,
    finding::Finding,
    waits::{WaitClass, WaitStat},
    workload::{PlanVariant, QueryFamily, RequestEvidence},
};

use super::admitted_catalog;
use crate::{
    heavy_query::{HeavyDiagnosis, Observations, StatementPlan},
    large_rows::LargeRowsDiagnosis,
    network_wait::NetworkWaitDiagnosis,
    query_family::QueryFamilyDiagnosis,
    repeated_request::RepeatedRequestDiagnosis,
    runtime_variation::ParameterSensitiveDiagnosis,
    test_scan::{assert_reports, findings, severity},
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
    let total = a_day * 10.0;
    let fixture = ScanFixture::healthy()
        .query("orders", "SELECT id, total FROM app.orders WHERE customer_id = 7", |query| {
            query.total_time_ms = total;
            query.mean_time_ms = total / query.executions;
        })
        .other_work(total / share - total)
        .admit();
    let (catalog, history) = (admitted_catalog(&fixture, 10.0), IntervalHistoryPolicy::NONE);
    findings(&fixture, &HeavyDiagnosis::bind(fixture.plans(), catalog, Box::new(CountersOnly), history))
}

/// A statement that waited `wait` of its `total` milliseconds a day for its client.
fn network(total: f64, wait: f64) -> Vec<Finding> {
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
        .admit();
    findings(&fixture, &NetworkWaitDiagnosis)
}

/// A statement whose two plans average 1 ms and `slow_ms`, the slow one for `slow_runs` of 1,000 runs.
fn two_plans(slow_ms: f64, slow_runs: f64) -> Vec<Finding> {
    let plan = |id: &str, executions: f64, mean_time_ms: f64| PlanVariant {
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
    };
    let fixture = ScanFixture::healthy()
        .query("search", "SELECT id FROM app.orders WHERE region = @region", |query| {
            query.plans = vec![plan("fast", 1_000.0 - slow_runs, 1.0), plan("slow", slow_runs, slow_ms)];
            query.total_time_ms = query.plans.iter().map(|plan| plan.total_time_ms).sum();
            query.mean_time_ms = query.total_time_ms / query.executions;
        })
        .admit();
    findings(&fixture, &ParameterSensitiveDiagnosis::bind(fixture.base(), fixture.policies(), |_| Ok(None)))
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
    let fixture = ScanFixture::healthy()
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

/// 100,000 runs of 1 ms, of which `slow` took two seconds.
fn slow_runs(slow: f64) -> Vec<Finding> {
    let (runs, slow_ms) = (100_000.0, 2_000.0);
    let fixture = ScanFixture::healthy()
        .query("report", "SELECT total FROM app.orders WHERE id = 7", |query| {
            query.executions = runs;
            query.total_time_ms = (runs - slow) + slow * slow_ms;
            query.mean_time_ms = query.total_time_ms / runs;
            query.max_time_ms = Some(slow_ms);
            let mean = query.mean_time_ms;
            let squares = (runs - slow) * (1.0 - mean).powi(2) + slow * (slow_ms - mean).powi(2);
            query.stddev_time_ms = Some((squares / runs).sqrt());
        })
        .admit();
    let check = UnstableDiagnosis::bind(
        fixture.contributed(BTreeMap::new()),
        |_, _, _, _| LockHolder { lead: String::new(), sql: None },
        None,
        IntervalHistoryPolicy::NONE,
    );
    findings(&fixture, &check)
}

fn documents() -> Vec<Finding> {
    let fixture = ScanFixture::healthy()
        .table("documents", |table| {
            table.rows = Some(32.0 * 1024.0);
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
    assert_reports("network-wait:export", Severity::High, network(10.0 * MINUTE, 10.0 * MINUTE));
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

    assert_eq!(severity(network(10.0 * MINUTE, 2.4 * MINUTE)), None);
    assert_eq!(severity(network(10.0 * MINUTE, 2.5 * MINUTE)), Some(Medium));
    assert_eq!(severity(network(10.0 * MINUTE, 9.9 * MINUTE)), Some(Medium));
    assert_eq!(severity(network(10.0 * MINUTE, 10.0 * MINUTE)), Some(High));
    assert_eq!(severity(network(MINUTE, 0.9 * MINUTE)), Some(Low));

    assert_eq!(severity(two_plans(5.9, 100.0)), None);
    assert_eq!(severity(two_plans(6.0, 100.0)), Some(Low));
    assert_eq!(severity(two_plans(6.0, 9.0)), None);
    assert_eq!(severity(two_plans(6.0, 10.0)), Some(Low));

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
