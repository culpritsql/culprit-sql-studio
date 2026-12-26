//! Each check of this package needs a scan that makes it report, or it could stop reporting unnoticed.

use culprit_check_kit::{
    SharedCheck,
    test_support::{ScanFixture, assert_reports, checks_without_a_scan, findings, severity},
};
use culprit_model::{
    CounterStart, Severity,
    finding::Finding,
    resources::{SignalUnit, signal_id},
    waits::{WaitClass, WaitStat},
};

use crate::{
    checks::{
        ClusterHealthDiagnosis, ConfigDiagnosis, RowLockWaitsDiagnosis, metadata_lock_waits::MetadataLockWaitsDiagnosis,
    },
    galera::ClusterHealth,
    histograms::{HistogramDiagnosis, HistogramQuery, HistogramStep},
};

fn healthy() -> ScanFixture {
    ScanFixture::shipped(&culprit_mysql_portable::PROFILE).dating_counters(CounterStart::ServerStart)
}

#[test]
fn every_check_has_a_scan_that_makes_it_report() {
    let silent = checks_without_a_scan(env!("CARGO_MANIFEST_DIR"), crate::MysqlCheck::ALL, &[SharedCheck::Config]);
    assert_eq!(silent, [""; 0], "a check without `assert_reports`");
}

#[test]
fn a_cluster_node_that_cant_serve_or_is_held_back_reports() {
    let node = |ready, paused| {
        let fixture = healthy().admit();
        let health = ClusterHealth {
            ready,
            connected: Some(true),
            primary_component: Some(true),
            local_state: None,
            flow_control_paused: paused,
            ..Default::default()
        };
        findings(&fixture, &ClusterHealthDiagnosis::bind(fixture.contributed(Some(health))))
    };
    assert_reports("cluster-health:orders", Severity::Medium, node(Some(false), None));

    assert_eq!(severity(node(Some(true), Some(0.0))), None);
    assert_eq!(severity(node(None, None)), None, "an unknown state isn't a problem");
    assert_eq!(severity(node(Some(true), Some(0.099))), None);
    assert_eq!(severity(node(Some(true), Some(0.1))), Some(Severity::Low));
}

#[test]
fn settings_that_hide_what_statements_cost_report() {
    let hidden = |performance_schema: &str, slow_query_log: &str| {
        let fixture = healthy()
            .setting("performance_schema", performance_schema)
            .setting("slow_query_log", slow_query_log)
            .setting("long_query_time", "10")
            .admit();
        findings(&fixture, &ConfigDiagnosis)
    };
    assert_reports("config:performance_schema", Severity::High, hidden("OFF", "OFF"));
    assert_eq!(severity(hidden("ON", "OFF")), Some(Severity::Low));
    assert_eq!(severity(hidden("ON", "ON")), None);
}

/// Row locks held statements up for `ms_an_hour`, and one statement recorded this share of its time as lock waits.
fn row_locks(ms_an_hour: f64, other_work: f64, lock_share: f64) -> Vec<Finding> {
    let total = ms_an_hour * ScanFixture::WINDOW_HOURS;
    let fixture = healthy()
        .total(signal_id::ROW_LOCK_WAITS, 1_000.0, SignalUnit::Count)
        .total(signal_id::ROW_LOCK_TIME, total, SignalUnit::Milliseconds)
        .total(signal_id::ROW_LOCK_AVG, total / 1_000.0, SignalUnit::Milliseconds)
        .query("q1", "UPDATE orders SET total = ? WHERE id = ?", |query| {
            query.total_time_ms = total;
            query.waits = vec![WaitStat {
                mechanism: None,
                category: Some(WaitClass::Lock),
                wait_type: None,
                wait_ms: Some(total * lock_share),
                tasks: None,
            }];
        })
        .other_work(other_work)
        .admit();
    findings(&fixture, &RowLockWaitsDiagnosis)
}

#[test]
fn rows_that_statements_wait_for_report() {
    const MINUTE: f64 = 60_000.0;
    const BUSY: f64 = 1e12;
    assert_reports("row-lock-waits:server", Severity::Medium, row_locks(30.0 * MINUTE, BUSY, 1.0));

    assert_eq!(severity(row_locks(MINUTE - 1.0, BUSY, 1.0)), None);
    assert_eq!(severity(row_locks(MINUTE, BUSY, 1.0)), Some(Severity::Low));
    assert_eq!(severity(row_locks(10.0 * MINUTE - 1.0, BUSY, 0.5)), Some(Severity::Low));
    assert_eq!(severity(row_locks(10.0 * MINUTE, BUSY, 0.5)), Some(Severity::Medium));
    assert_eq!(severity(row_locks(10.0 * MINUTE, BUSY, 0.49)), Some(Severity::Low), "no statement mostly waits");
    assert_eq!(severity(row_locks(MINUTE, 0.0, 0.5)), Some(Severity::Medium), "all of the database's time");
}

/// Nothing says what was waited for, and GET_LOCK waits here too. So it stays a small finding.
#[test]
fn definitions_that_sessions_wait_for_report() {
    let waited = |ms_an_hour: f64| {
        let fixture = healthy().total(signal_id::METADATA_LOCK_TIME, ms_an_hour, SignalUnit::Milliseconds).admit();
        findings(&fixture, &MetadataLockWaitsDiagnosis)
    };
    assert_reports("metadata-lock-waits:server", Severity::Low, waited(60_000.0));

    assert_eq!(severity(waited(59_999.0)), None);
    assert_eq!(severity(waited(3_600_000.0)), Some(Severity::Low));
}

/// MySQL guessed that a condition on `orders.status` keeps this percentage of the table.
fn guessed(kept_percent: f64, total_ms: f64, other_work: f64) -> Vec<Finding> {
    let fixture = healthy()
        .table("orders", |_| {})
        .query("q1", "SELECT * FROM orders WHERE status = ?", |query| query.total_time_ms = total_ms)
        .other_work(other_work)
        .with(|fields| fields.histograms = Some(Vec::new()))
        .admit();
    let step = HistogramStep {
        schema: "app".into(),
        table: "orders".into(),
        rows: Some(1_000.0),
        predicate_columns: vec!["status".into()],
        index_key_parts: Vec::new(),
        estimated_filtered_percent: Some(kept_percent),
        conditions: 1,
        one_table_scan: false,
        has_possible_key: false,
        ordering_columns: Vec::new(),
    };
    let query = HistogramQuery { id: "q1".into(), position: 0, total_time_ms: total_ms, steps: vec![step] };
    findings(&fixture, &HistogramDiagnosis::bind(fixture.contributed(vec![query])))
}

#[test]
fn a_filter_that_mysql_guesses_reports() {
    assert_reports("missing-histogram:app.orders", Severity::Medium, guessed(10.0, 10_000_000.0, 0.0));

    assert_eq!(severity(guessed(12.5, 10_000_000.0, 0.0)), None, "an estimate, not the fixed guess");
    assert_eq!(severity(guessed(10.0, 600_000.0, 0.0)), Some(Severity::Medium), "a minute a day");
    assert_eq!(severity(guessed(10.0, 599_999.0, 0.0)), Some(Severity::Low));
    assert_eq!(severity(guessed(10.0, 5_000_000.0, 95_000_000.0)), Some(Severity::Medium), "5% of the time");
    assert_eq!(severity(guessed(10.0, 4_999_999.0, 95_000_000.0)), Some(Severity::Low));
}
