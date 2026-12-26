//! When waiting for a worker is a problem of this database, and how bad it is.
use super::assess;
use crate::tests::healthy;
use culprit_check_kit::test_support::{ScanFixture, counted_for};
use culprit_check_kit::worker_queue::WorkerQueue;
use culprit_model::{
    CounterStart, MeasurementScope, Platform, Severity,
    finding::Confidence,
    resources::{Signal, SignalUnit, signal_id},
    waits::{SignalScope, WaitClass, WaitStat},
};

/// `now` tasks of the database wait for a worker. Since the start `hours` ago, which may be unknown, the server's tasks
/// waited `an_hour` milliseconds for each hour, and the statements of this database `own` in all.
fn queue(now: Option<f64>, an_hour: Option<f64>, hours: Option<f64>, own: f64, azure: bool) -> Option<WorkerQueue> {
    let scan = healthy()
        .query("orders", "SELECT * FROM app.orders", |query| {
            query.waits = vec![WaitStat {
                mechanism: None,
                category: Some(WaitClass::Workers),
                wait_type: None,
                wait_ms: Some(own),
                tasks: None,
            }];
        })
        .pressure(|pressure| {
            let mut push = |key, value, unit, scope, measured, counted_from| {
                let signal = Signal::new(key, "", value, unit, scope);
                pressure.signals.push(Signal { measurement_scope: Some(measured), counted_from, ..signal });
            };
            if let Some(now) = now {
                let (unit, scope) = (SignalUnit::Count, SignalScope::Now);
                push(signal_id::THREADPOOL_WAITING, now, unit, scope, MeasurementScope::Database, None);
            }
            if let Some(an_hour) = an_hour {
                let measured = if azure { MeasurementScope::Database } else { MeasurementScope::Server };
                let (unit, scope) = (SignalUnit::Milliseconds, SignalScope::Cumulative);
                let start =
                    hours.and_then(|hours| counted_for(hours, ScanFixture::TAKEN_AT, CounterStart::ServerStart));
                push(signal_id::THREADPOOL_WAIT_MS, an_hour * hours.unwrap_or(10.0), unit, scope, measured, start);
            }
        })
        .with(|fields| fields.server.platform = azure.then_some(Platform::AzureSqlDatabase))
        .admit();
    let fields = scan.base().fields();
    let queries = fields.workload.as_ref().unwrap().queries.iter();
    assess(&fields.server, fields.pressure.as_ref().unwrap(), fields.taken_at.as_str(), queries)
}

const DAY: Option<f64> = Some(24.0);
/// Enough waiting by this database's own statements to call the server's history its own.
const OWN: f64 = 60_000.0;

#[test]
fn a_task_that_waits_now_is_reported_with_little_confidence() {
    assert!(queue(Some(0.0), None, DAY, OWN, false).is_none() && queue(None, None, DAY, OWN, false).is_none());
    let one = queue(Some(1.0), None, DAY, 0.0, false).unwrap();
    assert_eq!((one.waiting, one.history, one.severity, one.confidence), (1.0, false, Severity::Low, Confidence::Low));
    assert_eq!(queue(Some(4.0), None, DAY, 0.0, false).unwrap().severity, Severity::Low);
    assert_eq!(queue(Some(5.0), None, DAY, 0.0, false).unwrap().severity, Severity::Medium);
}

/// The history counts every database of the server, so a statement of this one has to have waited too.
#[test]
fn the_servers_history_counts_only_with_waits_of_this_database() {
    let past = |an_hour, hours, own| queue(None, Some(an_hour), hours, own, false);
    let found = past(10_000.0, DAY, OWN).unwrap();
    assert_eq!((found.waiting, found.per_hour, found.hours, found.history), (0.0, Some(10_000.0), DAY, true));
    assert_eq!((found.severity, found.confidence), (Severity::Low, Confidence::Medium));
    assert!(past(9_999.0, DAY, OWN).is_none());
    assert!(past(10_000.0, DAY, OWN - 1.0).is_none(), "another database waited");
    assert!(past(1e9, Some(0.9), OWN).is_none(), "under an hour of counters is no rate");
    assert!(past(1e9, None, OWN).is_none(), "nothing says since when");
    assert!(past(10_000.0, Some(1.0), OWN).is_some());
    assert_eq!(past(59_999.0, DAY, OWN).unwrap().severity, Severity::Low);
    assert_eq!(past(60_000.0, DAY, OWN).unwrap().severity, Severity::Medium);
    assert!(queue(None, Some(10_000.0), DAY, 0.0, true).is_some(), "Azure SQL counts one database");
}

#[test]
fn both_together_are_certain() {
    let both = |now| {
        let found = queue(Some(now), Some(10_000.0), DAY, OWN, false).unwrap();
        (found.severity, found.confidence)
    };
    assert_eq!(both(4.0), (Severity::Low, Confidence::High));
    assert_eq!(both(5.0), (Severity::High, Confidence::High));
}
