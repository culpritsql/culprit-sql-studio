use culprit_check_kit::{lock_advice::LockHolder, test_support::ScanFixture};
use culprit_model::{Severity, finding::Finding, waits::WaitStat};

use super::*;
use culprit_check_kit::test_support::{assert_reports, findings, severity};

const MINUTE: f64 = 60_000.0;

/// One statement that ran for `total_ms` in ten days and recorded `lock_ms` of lock waits.
fn lock_time(total_ms: f64, lock_ms: f64) -> Vec<Finding> {
    let fixture = ScanFixture::healthy()
        .query("orders", "UPDATE app.orders SET state = 1 WHERE id = 7", |query| {
            query.total_time_ms = total_ms;
            query.waits = vec![WaitStat {
                mechanism: None,
                category: Some(WaitClass::Lock),
                wait_type: None,
                wait_ms: Some(lock_ms),
                tasks: None,
            }];
        })
        .admit();
    let check = LockTimeDiagnosis::bind(fixture.policies(), fixture.origin(), |_, _, _, _| LockHolder {
        lead: String::new(),
        sql: None,
    });
    findings(&fixture, &check)
}

#[test]
fn a_lock_wait_must_be_a_real_share_of_the_run_time() {
    assert_eq!(severity(lock_time(1_000.0 * MINUTE, 249.0 * MINUTE)), None);
    assert_reports("lock-time:orders", Severity::Medium, lock_time(1_000.0 * MINUTE, 250.0 * MINUTE));
}

#[test]
fn severity_follows_the_minutes_lost_a_day() {
    for (lock_ms, expected) in [
        (9_999.0, None),
        (10_000.0, Some(Severity::Low)),
        (10.0 * 4.9 * MINUTE, Some(Severity::Low)),
        (10.0 * 5.0 * MINUTE, Some(Severity::Medium)),
        (10.0 * 29.9 * MINUTE, Some(Severity::Medium)),
        (10.0 * 30.0 * MINUTE, Some(Severity::High)),
    ] {
        assert_eq!(severity(lock_time(lock_ms, lock_ms)), expected, "{lock_ms} ms in ten days");
    }
}
