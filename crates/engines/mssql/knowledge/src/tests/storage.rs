use culprit_model::Counter;
use std::collections::BTreeMap;

use culprit_check_kit::outlook::{EarlierLevel, EarlierLevels};
use culprit_check_kit::test_support::{ScanFixture, assert_reports, findings, severity};
use culprit_model::{
    Platform, Severity, cause::CauseSubject, file_kind::FileKind, finding::Finding, ledger::UtcHour,
    resources::FileScope,
};

use super::healthy;
use crate::{
    heap_table::HeapTableDiagnosis,
    pressure_checks::{
        allocation::{AllocationBytes, AllocationMeasurement, AllocationReading},
        log_reuse::LogReuseDiagnosis,
        page_latch::{PageLatchDiagnosis, PageLatchReading},
        storage_capacity::StorageCapacityDiagnosis,
    },
};

/// A file with `used` of its 100 bytes in use, that can grow without an end or not at all.
fn file(kind: FileKind, used: u64, grows: bool, reuse_wait: Option<&str>) -> Vec<AllocationReading> {
    vec![AllocationReading {
        origin: None,
        name: "orders".into(),
        subject_key: "orders-file".into(),
        kind,
        scope: FileScope::Database,
        parts: Vec::new(),
        reading: AllocationMeasurement::Exact(AllocationBytes {
            total_bytes: Counter::new(100),
            used_bytes: Counter::new(used),
            limit_bytes: None,
            growth_enabled: Some(grows),
        }),
        reuse_wait: reuse_wait.map(Into::into),
    }]
}

fn log_reuse(used: u64, grows: bool, reuse_wait: &str) -> Vec<Finding> {
    let fixture = healthy().admit();
    let readings = file(FileKind::Log, used, grows, Some(reuse_wait));
    findings(&fixture, &LogReuseDiagnosis::bind(fixture.contributed(readings)))
}

fn capacity(kind: FileKind, used: u64, grows: bool) -> Vec<Finding> {
    let fixture = healthy().admit();
    let readings = file(kind, used, grows, None);
    findings(&fixture, &StorageCapacityDiagnosis::bind(fixture.contributed(readings)))
}

/// A heap whose reads followed `forwarded` pointers in ten days.
fn heap(rows: f64, forwarded: f64) -> Vec<Finding> {
    let fixture = healthy()
        .table("orders", |table| {
            table.is_heap = Some(true);
            table.rows = Some(rows);
            table.forwarded_fetches = Some(forwarded);
        })
        .admit();
    findings(&fixture, &HeapTableDiagnosis::bind(fixture.origin()))
}

fn page_latches(waits: f64, wait_ms: f64, daily_wait_ms: Option<f64>) -> Vec<Finding> {
    let fixture = healthy().table("orders", |_| {}).index("orders", "pk_orders", &["id"], |_| {}).admit();
    let reading = PageLatchReading {
        page_latch_waits: waits,
        page_latch_wait_ms: wait_ms,
        leaf_inserts: Some(1_000_000.0),
        sequential_key: true,
        optimize_for_sequential_key: Some(false),
        counted_days: daily_wait_ms.map(|_| 10.0),
        daily_wait_ms,
    };
    findings(&fixture, &PageLatchDiagnosis::bind(fixture.contributed(BTreeMap::from([(0, reading)]))))
}

#[test]
fn storage_checks_report() {
    assert_reports("log-reuse-blocked:orders-file", Severity::High, log_reuse(95, false, "ACTIVE_TRANSACTION"));
    assert_reports("storage-capacity:orders-file", Severity::Medium, capacity(FileKind::Data, 99, false));
    assert_reports("heap-table:app.orders", Severity::Medium, heap(10_000_000.0, 50_000_000.0));
    let latches = page_latches(1_000_000.0, 10_000_000.0, Some(1_000_000.0));
    assert_reports("last-page-insert:app.orders.pk_orders", Severity::High, latches);
}

/// The first value of each rule that reports, or reports worse, beside the last that doesn't.
#[test]
fn storage_checks_change_their_mind_at_the_stated_values() {
    use Severity::{High, Low, Medium};

    assert_eq!(severity(log_reuse(74, false, "ACTIVE_TRANSACTION")), None);
    assert_eq!(severity(log_reuse(75, false, "ACTIVE_TRANSACTION")), Some(Medium));
    assert_eq!(severity(log_reuse(84, false, "ACTIVE_TRANSACTION")), Some(Medium));
    assert_eq!(severity(log_reuse(85, false, "ACTIVE_TRANSACTION")), Some(High));
    assert_eq!(severity(log_reuse(99, true, "ACTIVE_TRANSACTION")), Some(Medium), "it can still grow");
    assert_eq!(severity(log_reuse(84, true, "LOG_BACKUP")), None, "the next backup frees it");
    assert_eq!(severity(log_reuse(85, true, "LOG_BACKUP")), Some(Medium));
    assert_eq!(severity(log_reuse(99, false, "NOTHING")), None);

    assert_eq!(severity(capacity(FileKind::Data, 89, false)), None);
    assert_eq!(severity(capacity(FileKind::Data, 90, false)), Some(Low));
    assert_eq!(severity(capacity(FileKind::Data, 94, false)), Some(Low));
    assert_eq!(severity(capacity(FileKind::Data, 95, false)), Some(Medium));
    assert_eq!(severity(capacity(FileKind::Data, 99, true)), Some(Low), "it can still grow");
    assert_eq!(severity(capacity(FileKind::Log, 99, false)), Some(Low), "nothing keeps the log from being reused");

    assert_eq!(severity(heap(99_999.0, 1_000_000.0)), None);
    assert_eq!(severity(heap(100_000.0, 999_999.0)), Some(Low));
    assert_eq!(severity(heap(100_000.0, 1_000_000.0)), Some(Medium));

    assert_eq!(severity(page_latches(999.0, 10_000.0, Some(600_000.0))), None);
    assert_eq!(severity(page_latches(1_000.0, 9_999.0, Some(600_000.0))), None);
    assert_eq!(severity(page_latches(1_000_000.0, 10_000_000.0, Some(59_999.0))), None, "less than a minute a day");
    assert_eq!(severity(page_latches(1_000.0, 10_000.0, Some(60_000.0))), Some(Medium));
    assert_eq!(severity(page_latches(1_000.0, 10_000.0, Some(600_000.0))), Some(High));
    assert_eq!(severity(page_latches(1_000_000.0, 10_000_000.0, None)), Some(Low), "its days are unknown");
}

#[test]
fn a_log_that_is_about_to_be_full_says_what_holds_it() {
    for (reason, first_step) in [
        ("ACTIVE_TRANSACTION", "DBCC OPENTRAN"),
        ("REPLICATION", "CDC"),
        ("AVAILABILITY_REPLICA", "Availability Group"),
    ] {
        let found = log_reuse(90, false, reason).remove(0);
        assert!(found.title.contains(reason), "{}", found.title);
        assert!(found.summary.contains("9002"), "{reason}: {}", found.summary);
        assert!(found.fix.as_ref().unwrap().summary.contains(first_step), "{reason}");
    }
    assert_eq!(severity(log_reuse(95, false, "CHECKPOINT")), None, "it frees itself");
}

/// A file or log with 60 of its 100 bytes in use, after ten days with these highest values.
fn filling(kind: FileKind, grows: bool, highest: impl Fn(u32) -> f64) -> Vec<Finding> {
    filling_on(healthy(), file(kind, 60, grows, None), highest)
}

fn filling_on(server: ScanFixture, readings: Vec<AllocationReading>, highest: impl Fn(u32) -> f64) -> Vec<Finding> {
    let fixture = server.admit();
    let now = UtcHour::containing(&fixture.base().fields().taken_at);
    let level = |days: u32| {
        let highest = highest(days);
        EarlierLevel { at: now.earlier(i64::from(days) * 24), last: highest, highest }
    };
    let limit = CauseSubject::Limit { limit: "storage".into(), of: Some("orders-file".into()) };
    let fixture = fixture.with_earlier_levels(EarlierLevels::new(now, [(limit, (1..=10).map(level).collect())].into()));
    findings(&fixture, &StorageCapacityDiagnosis::bind(fixture.contributed(readings)))
}

/// A disk can be full before the file on it reaches its maximum. Azure SQL Database shows no disk to anybody.
#[test]
fn a_file_that_grows_towards_its_maximum_says_that_the_disk_is_unknown() {
    let says_so = |server: ScanFixture, total: u64, grows: bool| {
        let mut readings = file(FileKind::Data, 60, grows, None);
        readings[0].reading = AllocationMeasurement::Exact(AllocationBytes {
            total_bytes: Counter::new(total),
            used_bytes: Counter::new(60),
            limit_bytes: Some(Counter::new(100)),
            growth_enabled: Some(grows),
        });
        let found = filling_on(server, readings, |days| 60.0 - f64::from(days) * 2.0);
        let [finding] = &found[..] else { panic!("one file") };
        assert_eq!(finding.title, "orders is full in about 20 days");
        finding.summary.contains("Culprit doesn't know how much space its disk has left")
    };
    let azure = || healthy().with(|fields| fields.server.platform = Some(Platform::AzureSqlDatabase));
    assert!(says_so(healthy(), 70, true));
    assert!(!says_so(healthy(), 100, true), "it has all its space already");
    assert!(!says_so(healthy(), 100, false));
    assert!(!says_so(azure(), 70, true));
}

#[test]
fn a_file_is_reported_weeks_before_it_is_full() {
    let grows = |days: u32| 60.0 - f64::from(days) * 2.0;
    let [finding] = &filling(FileKind::Data, false, grows)[..] else { panic!("one file") };
    assert_eq!((finding.title.as_str(), finding.severity), ("orders is full in about 20 days", Severity::Low));
    assert!(finding.summary.contains("At the speed of the last 10 days"), "{}", finding.summary);

    assert!(filling(FileKind::Data, false, |_| 60.0).is_empty());
    assert!(filling(FileKind::Data, true, grows).is_empty(), "nobody knows how large the disk is");
    // One large load, and nothing since.
    assert!(filling(FileKind::Data, false, |days| if days > 4 { 20.0 } else { 60.0 }).is_empty());
}

#[test]
fn a_log_counts_with_the_highest_value_of_each_day() {
    // Now it's at 60, but it was at 80 yesterday, and it's emptied every day.
    assert!(filling(FileKind::Log, false, |_| 80.0).is_empty());
    let [finding] = &filling(FileKind::Log, false, |days| 82.0 - f64::from(days) * 2.0)[..] else { panic!("one log") };
    assert_eq!((finding.title.as_str(), finding.severity), ("orders is full in about 10 days", Severity::Medium));
}
