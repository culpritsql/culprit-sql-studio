use culprit_model::Counter;
use std::collections::BTreeMap;

use culprit_check_kit::test_support::{assert_reports, findings, severity};
use culprit_model::{Severity, file_kind::FileKind, finding::Finding, resources::FileScope};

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

/// A file with `used` of its 100 bytes in use, that can grow or not.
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
