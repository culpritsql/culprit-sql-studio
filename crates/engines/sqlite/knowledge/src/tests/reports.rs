//! Each check of this package needs a scan that makes it report, or it could stop reporting unnoticed.

use culprit_check_kit::{
    MetricValue, SharedCheck,
    test_support::{ScanFixture, assert_reports, checks_without_a_scan, findings, severity},
};
use culprit_model::{Severity, UtcInstant, measurement::CounterReading, workload::LoggedFailure};

use crate::{
    checks::{bind_config, diagnoses},
    file::SqliteFileHealth,
    foreign_keys::{BrokenForeignKey, BrokenForeignKeys},
};

fn healthy() -> ScanFixture {
    ScanFixture::of(&culprit_sqlite_portable::PROFILE)
}

#[test]
fn every_check_has_a_scan_that_makes_it_report() {
    let silent = checks_without_a_scan(env!("CARGO_MANIFEST_DIR"), crate::SqliteCheck::ALL, &[SharedCheck::Config]);
    assert_eq!(silent, [""; 0], "a check without `assert_reports`");
}

#[test]
fn a_write_ahead_log_that_isnt_checkpointed_reports() {
    const MB: f64 = 1024.0 * 1024.0;
    let wal = |bytes, before: Option<f64>| {
        let fixture = healthy().admit();
        let before =
            before.map(|count| CounterReading { at: ScanFixture::WINDOW_START.into(), count, reference: None });
        let health = SqliteFileHealth { wal_bytes: Some(bytes), before };
        findings(&fixture, &diagnoses::bind_wal(fixture.origin(), Some(&health)))
    };
    assert_reports("sqlite-wal:orders", Severity::Low, wal(1_024.0 * MB, None));

    assert_eq!(severity(wal(64.0 * MB - 1.0, None)), None);
    assert_eq!(severity(wal(64.0 * MB, None)), Some(Severity::Low));
    assert_eq!(severity(wal(20.0 * MB, Some(4.0 * MB))), Some(Severity::Low), "it grew by 16 MB");
    assert_eq!(severity(wal(20.0 * MB, Some(4.0 * MB + 1.0))), None);
}

#[test]
fn a_file_that_is_mostly_free_pages_reports() {
    let free = |pages: u32, of: u32| {
        let fixture = healthy()
            .setting("page_size", "4096")
            .setting("page_count", &of.to_string())
            .setting("freelist_count", &pages.to_string())
            .admit();
        findings(&fixture, &bind_config(fixture.origin(), None))
    };
    assert_reports("config:sqlite-free-pages", Severity::Low, free(4_096, 16_384));

    assert_eq!(severity(free(4_095, 4_095)), None, "under 16 MB");
    assert_eq!(severity(free(4_096, 16_385)), None, "under a quarter of the file");
}

#[test]
fn rows_that_break_a_foreign_key_report() {
    let broken = |keys: Option<Vec<BrokenForeignKey>>| {
        let fixture = healthy().admit();
        let broken = keys.map(|keys| BrokenForeignKeys { keys });
        findings(&fixture, &bind_config(fixture.origin(), broken.as_ref()))
    };
    let key = BrokenForeignKey {
        table: "orders".into(),
        columns: vec!["customer_id".into()],
        parent: "customers".into(),
        rows: 1,
        more: false,
        row_ids: vec!["7".into()],
    };
    assert_reports("config:sqlite-foreign-keys", Severity::Medium, broken(Some(vec![key.clone()])));

    // Two metrics for each key: how many rows it has, and which.
    let shown = |keys: Vec<BrokenForeignKey>| {
        let found = broken(Some(keys)).remove(0);
        found.metrics.into_iter().map(|metric| metric.value).collect::<Vec<_>>()
    };
    assert_eq!(shown(vec![key.clone(); 5]).len(), 10);
    assert_eq!(shown(vec![key.clone(); 6]).len(), 10, "the fix asks SQLite for the others");
    let row_ids = |rows| shown(vec![BrokenForeignKey { rows, ..key.clone() }]).pop();
    assert_eq!(row_ids(1), Some(MetricValue::Text("7".into())));
    assert_eq!(row_ids(2), Some(MetricValue::Text("7, …".into())), "one of two");

    assert_eq!(severity(broken(Some(vec![]))), None, "every row has its parent");
    assert_eq!(severity(broken(None)), None, "nobody looked");
}

#[test]
fn errors_the_application_logged_report() {
    let logged = |code: &str, count, last_at: Option<&str>| {
        let fixture = healthy().admit();
        let row = LoggedFailure {
            query_id: "q1".into(),
            statement: "INSERT INTO orders VALUES (?)".into(),
            code: code.into(),
            count,
            first_at: None,
            last_at: last_at.map(|at| UtcInstant::parse(at).unwrap()),
        };
        findings(&fixture, &diagnoses::bind_logged_errors(fixture.origin(), vec![&row]))
    };
    let now = Some(ScanFixture::TAKEN_AT);
    assert_reports("logged-errors:q1:SQLITE_FULL", Severity::Medium, logged("SQLITE_FULL", 1.0, now));

    assert_eq!(severity(logged("SQLITE_FULL", 0.0, now)), None);
    assert_eq!(severity(logged("SQLITE_FULL", 1.0, Some("2026-10-10T12:00:00Z"))), Some(Severity::Medium));
    assert_eq!(
        severity(logged("SQLITE_FULL", 1.0, Some("2026-10-10T11:59:59Z"))),
        Some(Severity::Low),
        "over a day ago"
    );
    assert_eq!(severity(logged("SQLITE_FULL", 1.0, None)), Some(Severity::Low), "at an unknown time");
    assert_eq!(severity(logged("SQLITE_BUSY", 1_000.0, now)), Some(Severity::Low));
}
