use culprit_check_kit::{
    Contributed,
    connection_churn::{AcceptedConnections, ConnectionChurnRule},
    engine_policy::{AnalysisPolicies, EngineAnalysisPolicy},
    test_support::profile::PROFILE,
    test_support::{ScanFixture, assert_reports, findings, severity},
    worker_queue::{WorkerPressureWords, WorkerQueue},
};
use culprit_model::{
    FileKind, Fix, MeasurementScope, Severity,
    catalog::{ConstraintIssue, ConstraintKind},
    finding::{Confidence, Finding},
    format,
    measurement::CounterReading,
    plan::deadlock::{Deadlock, DeadlockProcess, DeadlockReport},
    resources::{
        FileIo, FileIoContext, FileScope, OpenTransaction, OperationalCounter, OperationalCounterKind, SignalUnit,
        signal_id,
    },
    t,
};

use crate::{
    connection_churn::ConnectionChurnDiagnosis,
    deadlocks::DeadlocksDiagnosis,
    held_cleanup::HeldCleanupDiagnosis,
    operational_errors::OperationalErrorsDiagnosis,
    sequence_capacity::{CapacityEvidence, SequenceCapacityDiagnosis},
    slow_storage::SlowStorageDiagnosis,
    untrusted_constraint::UntrustedConstraintDiagnosis,
    worker_pressure::WorkerPressureDiagnosis,
};

const GB: f64 = 1024.0 * 1024.0 * 1024.0;

/// An owner that reports ten new connections a second unless its sessions last a minute.
static CHURN: ConnectionChurnRule = ConnectionChurnRule {
    reported_from: |_| Some(10.0),
    kept_open: |evidence| evidence.session_length().is_some_and(|seconds| seconds >= 60.0),
    accepted: |&AcceptedConnections { product, ago, rate }| {
        t!("check.connection_churn.accepted.postgres", engine = product, ago = ago, rate = rate)
    },
    explain: |_| t!("check.connection_churn.detail.postgres"),
    fix: |_, _| Fix { summary: t!("check.connection_churn.fix.postgres"), sql: None, cost: None },
};
static OWNER: EngineAnalysisPolicy =
    EngineAnalysisPolicy { connection_churn: Some(&CHURN), ..EngineAnalysisPolicy::default_for(PROFILE.id) };

/// New connections a second, each session lasting `seconds`.
fn connections(rate: f64, seconds: f64) -> Vec<Finding> {
    let fixture = ScanFixture::healthy()
        .signal(signal_id::NEW_CONNECTIONS, rate, SignalUnit::PerSecond)
        .signal(signal_id::SESSION_LENGTH, seconds, SignalUnit::Seconds)
        .admit()
        .with_policies(AnalysisPolicies::new([&OWNER]).unwrap());
    findings(&fixture, &ConnectionChurnDiagnosis::bind(None))
}

/// A transaction open for `seconds` that keeps `gigabytes` of row versions.
fn open_transaction(seconds: f64, gigabytes: f64) -> Vec<Finding> {
    let fixture = ScanFixture::healthy()
        .pressure(|pressure| {
            pressure.oldest_transaction = Some(OpenTransaction {
                session: "77".into(),
                seconds,
                held_bytes: Some(gigabytes * GB),
                ..Default::default()
            });
        })
        .admit();
    findings(&fixture, &HeldCleanupDiagnosis::bind(fixture.contributed(Vec::new()), None))
}

/// Events one counter has recorded, and how many of them came in the last hour.
fn errors(kind: OperationalCounterKind, scope: FileScope, last_hour: Option<f64>) -> Vec<Finding> {
    let fixture = ScanFixture::healthy().admit();
    let count = 100.0;
    let counter = OperationalCounter {
        kind,
        subject: "orders".into(),
        scope,
        count,
        since: None,
        last_event_at: None,
        before: last_hour.map(|recent| CounterReading {
            at: "2026-10-11T11:00:00Z".into(),
            count: count - recent,
            reference: None,
        }),
    };
    findings(&fixture, &OperationalErrorsDiagnosis::bind(fixture.contributed(vec![counter])))
}

/// A table of `rows` whose only key is a signed 32-bit integer.
fn integer_key(rows: f64) -> Vec<Finding> {
    let fixture = ScanFixture::healthy()
        .table("events", |table| table.rows = Some(rows))
        .column("events", "id", "int")
        .index("events", "pk_events", &["id"], |index| index.is_primary_key = true)
        .admit();
    let evidence: Contributed<_> =
        fixture.contributed(CapacityEvidence { sequences: Vec::new(), partitions: Vec::new(), index_catalog: true });
    findings(&fixture, &SequenceCapacityDiagnosis::bind(evidence))
}

/// Reads of this database's data file since the fixture's counters started, ten days ago.
fn reads(count: f64, average_ms: f64) -> Vec<Finding> {
    reads_of(count, average_ms, |_| {})
}

fn reads_of(count: f64, average_ms: f64, change: impl FnOnce(&mut FileIo)) -> Vec<Finding> {
    let mut file = FileIo {
        name: "data".into(),
        kind: FileKind::Data,
        context: FileIoContext::STORAGE,
        database: Some("orders".into()),
        reads: count,
        read_ms: Some(count * average_ms),
        queued_read_ms: None,
        read_bytes: Some(count * 8192.0),
        writes: 0.0,
        write_ms: None,
        queued_write_ms: None,
        write_bytes: None,
        logical_size: None,
        maximum_size: None,
        scope: Some(FileScope::Database),
        stats_reset: Some(ScanFixture::WINDOW_START.into()),
        write_operation: None,
    };
    change(&mut file);
    let fixture = ScanFixture::healthy().pressure(|pressure| pressure.files.push(file)).admit();
    findings(&fixture, &SlowStorageDiagnosis)
}

/// Connections in use now and at the busiest moment, in percent of the limit.
fn connection_limit(used: f64, peak: f64) -> Vec<Finding> {
    let fixture = ScanFixture::healthy()
        .signal(signal_id::CONNECTIONS, used, SignalUnit::Percent)
        .signal(signal_id::MAX_USED_CONNECTIONS, peak, SignalUnit::Percent)
        .admit();
    findings(&fixture, &WorkerPressureDiagnosis::bind(None, WorkerPressureWords::default()))
}

/// `graphs` deadlocks dated within the report's `hours`.
fn deadlocks(graphs: usize, hours: f64) -> Vec<Finding> {
    let graph = |at: usize| {
        let session = |id: usize| DeadlockProcess { id: id.to_string(), ..Default::default() };
        let at = format!("2026-10-11T11:{at:02}:00Z");
        Deadlock::new("fixture", Some(at), vec![session(1), session(2)], Vec::new())
    };
    deadlock_report(|report| {
        report.deadlocks = (0..graphs).map(graph).collect();
        report.since_hours = hours;
    })
}

fn deadlock_report(change: impl FnOnce(&mut DeadlockReport)) -> Vec<Finding> {
    let mut report = DeadlockReport {
        scope: Some(MeasurementScope::Database),
        deadlocks: Vec::new(),
        source: "fixture".into(),
        since_hours: 24.0,
        counted: None,
        counted_since: None,
        note: None,
        recent_only: false,
        lock_waits_logged: None,
    };
    change(&mut report);
    let fixture = ScanFixture::healthy().with(|fields| fields.deadlocks = Some(report)).admit();
    findings(&fixture, &DeadlocksDiagnosis)
}

/// A constraint on `invoices` whose existing rows nobody checked, or that is switched off.
fn constraint(disabled: bool) -> Vec<Finding> {
    let fixture = ScanFixture::healthy()
        .table("invoices", |_| {})
        .with(|fields| {
            fields.constraints.push(ConstraintIssue {
                schema: "app".into(),
                table: "invoices".into(),
                name: "ck_total".into(),
                kind: ConstraintKind::Check,
                disabled,
                inheritance_child: false,
            });
        })
        .admit();
    findings(&fixture, &UntrustedConstraintDiagnosis)
}

#[test]
fn server_checks_report() {
    assert_reports("deadlocks:cycle:unknown", Severity::High, deadlocks(10, 24.0));
    assert_reports("untrusted-constraint:app.invoices", Severity::Medium, constraint(true));
    assert_reports("connection-churn:server", Severity::Medium, connections(50.0, 1.0));
    assert_reports("held-cleanup:77", Severity::High, open_transaction(10_800.0, 0.0));
    assert_reports(
        "operational-errors:checksum-failures:orders",
        Severity::High,
        errors(OperationalCounterKind::ChecksumFailures, FileScope::Database, None),
    );
    assert_reports("sequence-capacity:int32-pk:app.events.id", Severity::High, integer_key(500_000_000.0));
    assert_reports(
        "slow-storage:ad2d20a90a042d7c079333745042113514a9903184b8c0c4d0c7001d2093cb87",
        Severity::Medium,
        reads(30_000.0, 20.0),
    );
    assert_reports("worker-pressure:server", Severity::Low, connection_limit(85.0, 85.0));
}

/// The first value of each rule that reports, or reports worse, beside the last that doesn't.
#[test]
fn server_checks_change_their_mind_at_the_stated_values() {
    use Severity::{High, Low, Medium};

    assert_eq!(severity(connections(9.9, 1.0)), None);
    assert_eq!(severity(connections(10.0, 1.0)), Some(Low));
    assert_eq!(severity(connections(49.9, 1.0)), Some(Low));
    assert_eq!(severity(connections(50.0, 1.0)), Some(Medium));
    assert_eq!(severity(connections(50.0, 1.1)), Some(Low));
    assert_eq!(severity(connections(50.0, 60.0)), None);

    assert_eq!(severity(open_transaction(299.0, 1.0)), None);
    assert_eq!(severity(open_transaction(300.0, 0.9)), None);
    assert_eq!(severity(open_transaction(300.0, 1.0)), Some(Medium));
    assert_eq!(severity(open_transaction(300.0, 10.0)), Some(High));
    assert_eq!(severity(open_transaction(10_799.0, 0.0)), Some(Medium));
    assert_eq!(severity(open_transaction(10_800.0, 0.0)), Some(High));

    let (checksums, archive) = (OperationalCounterKind::ChecksumFailures, OperationalCounterKind::ArchiveFailures);
    assert_eq!(severity(errors(checksums, FileScope::Database, None)), Some(High));
    assert_eq!(severity(errors(checksums, FileScope::Server, None)), Some(Low));
    assert_eq!(severity(errors(archive, FileScope::Database, None)), Some(Low));
    assert_eq!(severity(errors(archive, FileScope::Database, Some(9.0))), Some(Low));
    assert_eq!(severity(errors(archive, FileScope::Database, Some(10.0))), Some(Medium));
    assert_eq!(severity(errors(archive, FileScope::Server, Some(10.0))), Some(Low));

    assert_eq!(severity(integer_key(99_999_999.0)), None);
    assert_eq!(severity(integer_key(100_000_000.0)), Some(Medium));
    assert_eq!(severity(integer_key(499_999_999.0)), Some(Medium));
    assert_eq!(severity(integer_key(500_000_000.0)), Some(High));

    assert_eq!(severity(reads(999.0, 20.0)), None);
    assert_eq!(severity(reads(1_000.0, 19.9)), None);
    assert_eq!(severity(reads(1_000.0, 20.0)), Some(Low));
    assert_eq!(severity(reads(29_999.0, 20.0)), Some(Low));
    assert_eq!(severity(reads(30_000.0, 20.0)), Some(Medium));
    // Backups read 64 KB at a time and are slow for it. Another database's file isn't this one's problem.
    let read_bytes = |bytes: f64| reads_of(30_000.0, 20.0, |file| file.read_bytes = Some(30_000.0 * bytes));
    assert_eq!(severity(read_bytes(65_535.0)), Some(Medium));
    assert_eq!(severity(read_bytes(65_536.0)), Some(Low));
    assert_eq!(severity(reads_of(30_000.0, 20.0, |file| file.read_bytes = None)), Some(Low));
    assert_eq!(severity(reads_of(30_000.0, 20.0, |file| file.database = Some("other".into()))), Some(Low));

    assert_eq!(severity(connection_limit(84.9, 99.9)), None);
    assert_eq!(severity(connection_limit(85.0, 85.0)), Some(Low));
    assert_eq!(severity(connection_limit(10.0, 100.0)), Some(Low));

    // How often they come decides, not how many there are.
    assert_eq!(severity(deadlocks(2, 24.0)), Some(Low));
    assert_eq!(severity(deadlocks(3, 24.0)), Some(Medium));
    assert_eq!(severity(deadlocks(9, 24.0)), Some(Medium));
    assert_eq!(severity(deadlocks(10, 24.0)), Some(High));
    assert_eq!(severity(deadlocks(10, 240.0)), Some(High));
    assert_eq!(severity(deadlocks(10, 241.0)), Some(Medium));
    assert_eq!(severity(deadlocks(3, 720.0)), Some(Medium));
    assert_eq!(severity(deadlocks(3, 721.0)), Some(Low));
    // A bare counter needs three, one in ten days, and for more than Low a known start and ten a day.
    let counted = |count, since: Option<&str>| {
        severity(deadlock_report(|report| {
            report.counted = Some(count);
            report.counted_since = since.map(Into::into);
            report.note = Some(culprit_model::message!("evidence.deadlocks.limited_history").into());
        }))
    };
    assert_eq!(counted(2.0, Some(ScanFixture::WINDOW_START)), None);
    assert_eq!(counted(3.0, Some(ScanFixture::WINDOW_START)), Some(Low));
    assert_eq!(counted(10.0, Some("2026-07-03T12:00:00Z")), Some(Low), "in 100 days");
    assert_eq!(counted(10.0, Some("2026-07-02T12:00:00Z")), None, "in 101 days");
    assert_eq!((counted(2.0, None), counted(3.0, None)), (None, Some(Low)), "nobody knows since when");
    assert_eq!(counted(99.0, Some(ScanFixture::WINDOW_START)), Some(Low));
    assert_eq!(counted(100.0, Some(ScanFixture::WINDOW_START)), Some(Medium));
    assert_eq!(counted(100.0, None), Some(Low));
    assert_eq!(counted(100.0, Some("2026-10-11T11:01:00Z")), Some(Low));
    let shared = deadlock_report(|report| {
        report.scope = Some(MeasurementScope::Server);
        report.counted = Some(100.0);
    });
    assert_eq!(severity(shared), None, "another database's deadlocks");

    assert_eq!(severity(constraint(false)), Some(Low));
    assert_eq!(severity(constraint(true)), Some(Medium));
}

/// A counter that stood at `count` at an earlier scan and stands at 100 now, at noon on October 11.
fn since_scan(at: &str, count: f64) -> Vec<Finding> {
    let fixture = ScanFixture::healthy().admit();
    let counter = OperationalCounter {
        kind: OperationalCounterKind::ArchiveFailures,
        subject: "orders".into(),
        scope: FileScope::Database,
        count: 100.0,
        since: None,
        last_event_at: None,
        before: Some(CounterReading { at: at.into(), count, reference: None }),
    };
    findings(&fixture, &OperationalErrorsDiagnosis::bind(fixture.contributed(vec![counter])))
}

/// Errors are new when they came since a scan at most 30 hours ago. That none came is only said of a
/// scan at least 19 hours and 12 minutes ago: a shorter time can't tell.
#[test]
fn errors_are_new_only_since_a_recent_scan() {
    use Severity::{Low, Medium};
    assert_eq!(severity(since_scan("2026-10-10T06:00:00Z", 90.0)), Some(Medium));
    assert_eq!(severity(since_scan("2026-10-10T05:59:00Z", 90.0)), Some(Low));
    assert_eq!(severity(since_scan(ScanFixture::TAKEN_AT, 90.0)), Some(Low), "no time has passed");
    assert_eq!(severity(since_scan("2026-10-10T12:00:00Z", 101.0)), Some(Low), "the counter started again");
    assert_eq!(severity(since_scan("2026-10-10T16:48:00Z", 100.0)), None);
    assert_eq!(severity(since_scan("2026-10-10T16:49:00Z", 100.0)), Some(Low));
}

/// The words say what the server counted, and nothing about a value it doesn't have.
#[test]
fn a_worker_queue_is_told_by_what_was_seen() {
    let queue = |waiting, total| {
        let fixture = ScanFixture::healthy().admit();
        let seen = WorkerQueue {
            waiting,
            total,
            hours: Some(24.0),
            per_hour: total,
            history: total.is_some(),
            severity: Severity::Medium,
            confidence: Confidence::High,
        };
        let queue = fixture.contributed(seen);
        findings(&fixture, &WorkerPressureDiagnosis::bind(Some(queue), WorkerPressureWords::default())).remove(0)
    };
    let waiting = t!("check.worker_pressure.summary.waiting", n = 3, count = format::count(3.0));
    let both = queue(3.0, Some(60_000.0));
    assert_eq!(both.metrics.len(), 2);
    assert_eq!(both.title.as_str(), t!("check.worker_pressure.title.waiting", n = 3, count = format::count(3.0)));
    assert!(both.summary.as_str().contains(&waiting));
    let past = queue(0.0, Some(60_000.0));
    assert_eq!(past.metrics.len(), 1);
    assert_ne!(past.title, both.title);
    assert!(!past.summary.as_str().contains(&t!("check.worker_pressure.summary.waiting", n = 0, count = "0")));
    assert_eq!(queue(3.0, Some(0.0)).metrics.len(), 1, "a total of zero says nothing");
}

/// The busiest moment is said only when the connections aren't near the limit now.
#[test]
fn the_busiest_moment_is_said_when_it_has_passed() {
    let summary = |used, peak| connection_limit(used, peak).remove(0).summary.to_string();
    let lowered = |percent: &str| t!("check.worker_pressure.summary.lowered", percent = format::digits(percent.into()));
    assert!(summary(10.0, 101.0).contains(&lowered("101")));
    assert!(!summary(10.0, 100.0).contains(&lowered("100")), "it was at the limit, not above it");
    assert!(!summary(85.0, 101.0).contains(&lowered("101")));
    assert!(summary(84.0, 101.0).contains(&lowered("101")));
}
