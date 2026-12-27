use culprit_check_kit::test_support::ScanFixture;
use culprit_model::{
    Counter, CounterStart, FileKind, MeasurementScope,
    catalog::{IndexUsageScope, TableStat},
    coverage::sources,
    plan::deadlock::{Deadlock, DeadlockProcess, DeadlockReport},
    posture::{POSTURE_SOURCE, PostureSnapshot},
    resources::{
        FileIo, FileIoContext, FileScope, OpenTransaction, OperationalCounter, OperationalCounterKind, SignalUnit,
        TransactionActivity, signal_id,
    },
    workload::{ParallelWorkerCounts, QueryFamily},
};
use culprit_postgres_knowledge::{
    maintenance::FreezeAge,
    scan_sources::{
        ARCHIVER, CHECKPOINTS, CHECKSUM_FAILURES, CONNECTIONS, DATABASE_STATS, STANDBY_CONFLICTS, SUBSCRIPTION_ERRORS,
    },
};

use super::{connections, draft, fixture, of_the_server, sequence};
use crate::SnapshotDraft;

/// A managed server that anyone may reach, with a primary key that is nearly used up.
pub(super) fn managed() -> SnapshotDraft {
    let fixture = fixture(&culprit_postgres_portable::PROFILE)
        .table("orders", |table| (table.rows, table.is_heap) = (Some(1_900_000_000.0), None))
        .column("orders", "id", "integer")
        .index("orders", "orders_pkey", &["id"], |index| {
            (index.is_primary_key, index.is_unique) = (true, true);
            (index.seeks, index.lookups, index.writes) = (None, None, None);
        })
        .query("7", "SELECT total FROM app.orders WHERE id IN ($1, $2)", |_| {})
        .query("8", "SELECT total FROM app.orders WHERE id IN ($1, $2, $3)", |_| {})
        .with(|fields| {
            fields.query_families.push(QueryFamily {
                key: "SELECT total FROM app.orders WHERE id IN (...)".into(),
                sample: "SELECT total FROM app.orders WHERE id IN ($1, $2)".into(),
                variants: 1_500.0,
                executions: 4_000.0,
                total_time_ms: 4_000.0,
                cached_bytes: None,
                query_ids: vec!["7".into(), "8".into()],
            });
        });
    let mut scan = draft(fixture, &[POSTURE_SOURCE, sources::SEQUENCE_CAPACITY]);
    scan.set_posture(Some(Box::new(PostureSnapshot {
        public_network_access: Some(true),
        tls_enforced: Some(false),
        password_auth_enabled: Some(true),
        backup_retention_days: Some(3),
        ..Default::default()
    })));
    scan.set_sequences(vec![sequence("ticket_number", 1_000)]);
    scan
}

/// Its transaction IDs and MultiXacts are past the server's own limit, and pages failed their checksum.
pub(super) fn aging() -> SnapshotDraft {
    let read = [
        culprit_postgres_knowledge::scan_sources::MULTIXACTS.name,
        ARCHIVER.name,
        CHECKSUM_FAILURES.name,
        STANDBY_CONFLICTS.name,
        SUBSCRIPTION_ERRORS.name,
    ];
    let fixture = fixture(&culprit_postgres_portable::PROFILE)
        .setting("datfrozenxid_age", "2000000000")
        .setting("autovacuum_freeze_max_age", "200000000");
    let mut scan = draft(fixture, &read);
    crate::analysis::postgres_settings_fixture::set_multixacts(
        &mut scan,
        vec![FreezeAge { subject: "app.orders".into(), age: 600_000_000.0, freeze_max_age: Some(200_000_000.0) }],
    );
    scan.set_counters(vec![OperationalCounter {
        kind: OperationalCounterKind::ChecksumFailures,
        subject: "orders".into(),
        scope: FileScope::Database,
        count: 3.0,
        since: Some(ScanFixture::WINDOW_START.into()),
        last_event_at: Some("2026-10-11T10:00:00Z".into()),
        before: None,
    }]);
    scan
}

/// Its connections are nearly used up and most checkpoints were asked for, or neither.
pub(super) fn busy(is_busy: bool) -> SnapshotDraft {
    let percent = |busy| if is_busy { busy } else { 1.0 };
    let signals = vec![
        connections(percent(92.0)),
        of_the_server(signal_id::CHECKPOINTS_REQUESTED, percent(62.0), SignalUnit::Percent),
        of_the_server(signal_id::CHECKPOINTS, 50.0, SignalUnit::Count),
    ];
    let fixture = fixture(&culprit_postgres_portable::PROFILE)
        .with(|fields| fields.pressure.get_or_insert_default().signals = signals);
    draft(fixture, &[CHECKPOINTS.name, CONNECTIONS.name])
}

/// Tables whose indexes, rows or full reads cost more than they have to, a different one for each problem.
pub(super) fn with_costly_tables() -> SnapshotDraft {
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * MB;
    let table = |scan: ScanFixture, name: &str, change: fn(&mut TableStat)| {
        scan.table(name, |table| {
            table.is_heap = None;
            change(table);
        })
    };
    let index = |scan: ScanFixture, table: &str, name: &str, columns: &[&str], reads: f64, size_bytes: f64| {
        scan.index(table, name, columns, |index| {
            (index.seeks, index.lookups, index.writes) = (None, None, None);
            (index.reads, index.size_bytes) = (Some(reads), Some(size_bytes));
        })
    };
    let mut scan = fixture(&culprit_postgres_portable::PROFILE).dating_counters(CounterStart::StatisticsReset);
    scan = table(scan, "events", |table| table.inserts = Some(500_000.0));
    for column in ["kind", "device", "country", "browser", "campaign", "referrer", "version"] {
        scan = index(scan, "events", &format!("ix_events_{column}"), &[column], 1_000.0, MB);
    }
    scan = table(scan, "invoices", |_| {});
    scan = index(scan, "invoices", "ix_customer_note", &["customer_id", "note"], 10.0, MB);
    scan = index(scan, "invoices", "ix_customer_day_note", &["customer_id", "day", "note"], 1_000.0, MB);
    scan = table(scan, "payments", |_| {});
    scan = index(scan, "payments", "ix_payments_note", &["note"], 0.0, 100.0 * MB);
    scan = table(scan, "documents", |table| {
        (table.rows, table.total_bytes, table.data_bytes) = (Some(32_768.0), Some(GB), Some(GB));
        (table.in_row_bytes, table.lob_bytes) = (Some(0.1 * GB), Some(0.9 * GB));
    });
    scan = table(scan, "visits", |table| {
        (table.rows, table.seq_scans, table.seq_rows_read) = (Some(50_000.0), Some(200_000.0), Some(1e10));
    });
    let mut scan = draft(scan, &[]);
    scan.set_index_usage_scope(Some(IndexUsageScope::ConnectedMember));
    scan
}

/// A query with a slow tail and another that cannot get any of its requested workers.
pub(super) fn with_costly_statements() -> SnapshotDraft {
    let fixture = fixture(&culprit_postgres_portable::PROFILE)
        .query("lookup", "SELECT total FROM app.orders WHERE id = $1", |query| {
            let (runs, slow, slow_ms) = (100_000.0, 1_000.0, 2_000.0);
            query.executions = runs;
            query.total_time_ms = (runs - slow) + slow * slow_ms;
            let mean = query.total_time_ms / runs;
            let squares = (runs - slow) * (1.0 - mean).powi(2) + slow * (slow_ms - mean).powi(2);
            query.mean_time_ms = mean;
            query.max_time_ms = Some(slow_ms);
            query.stddev_time_ms = Some((squares / runs).sqrt());
        })
        .query("report", "SELECT sum(total) FROM app.orders", |query| {
            let workers = ParallelWorkerCounts { requested: Counter::new(1_000), launched: Counter::new(0) };
            query.costs = Some(workers.into());
        });
    draft(fixture, &[])
}

/// A transaction stays open for hours, sessions deadlock, its disk is slow and an application opens a connection for
/// each request.
pub(super) fn held_up() -> SnapshotDraft {
    let deadlock = |minute: u32| {
        let session = |id: &str| DeadlockProcess { id: id.into(), session: Some(id.into()), ..Default::default() };
        let at = format!("2026-10-11T11:{minute:02}:00Z");
        Deadlock::new("postgresql.log", Some(at), vec![session("4711"), session("4712")], Vec::new())
    };
    let data = FileIo {
        name: "tables and indexes".into(),
        kind: FileKind::Data,
        context: FileIoContext::STORAGE,
        database: Some("orders".into()),
        reads: 30_000.0,
        read_ms: Some(600_000.0),
        queued_read_ms: None,
        read_bytes: Some(30_000.0 * 8_192.0),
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
    let fixture = fixture(&culprit_postgres_portable::PROFILE)
        .dating_counters(CounterStart::StatisticsReset)
        .total(signal_id::NEW_CONNECTIONS, 50.0, SignalUnit::PerSecond)
        .total(signal_id::SESSION_LENGTH, 1.0, SignalUnit::Seconds)
        .pressure(|pressure| pressure.files.push(data))
        .with(|fields| {
            fields.deadlocks = Some(DeadlockReport {
                scope: Some(MeasurementScope::Database),
                deadlocks: [50, 40, 30].map(deadlock).into(),
                source: "postgresql.log".into(),
                since_hours: 24.0,
                counted: None,
                counted_since: None,
                note: None,
                recent_only: false,
                lock_waits_logged: None,
            });
        });
    let mut scan = draft(fixture, &[DATABASE_STATS.name, sources::OPEN_TRANSACTIONS]);
    let oldest = OpenTransaction {
        session: "869".into(),
        seconds: 10_800.0,
        activity: TransactionActivity::IdleInTransaction,
        state: Some("idle in transaction".into()),
        ..Default::default()
    };
    crate::analysis::retention_fixture::install(&mut scan, oldest);
    scan
}
