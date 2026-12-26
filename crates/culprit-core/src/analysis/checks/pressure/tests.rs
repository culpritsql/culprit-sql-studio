use super::{
    Confidence, Finding, MINUTE_MS, Pressure, Snapshot, WaitClass, checkpoint_pressure, compile_pressure, format,
    held_cleanup, memory_grant, memory_queue, network_wait, row_lock_waits, tier_limit, worker_pressure,
};
use super::{started, startup_wait};
use crate::analysis::waits::snapshot_with;
use crate::{ResourceSample, WaitStat};
use culprit_model::Counter;
use culprit_model::MeasurementScope;
use culprit_model::finding::Actionability;
use culprit_model::resources::{CleanupHolder, TransactionActivity};
use culprit_model::resources::{OpenTransaction, Signal, SignalThresholds, SignalUnit};
use culprit_model::{Severity, SignalScope};
use culprit_mssql::resources::scan_pressure::signals::{pending_grants_signal, threadpool_now_signal};
use culprit_postgres_knowledge::facts as postgres;

fn with_signals(engine: culprit_model::EngineId, signals: Vec<Signal>) -> Snapshot {
    let mut s = snapshot_with(engine);
    s.pressure = Some(Pressure {
        base: culprit_model::resources::Pressure { signals, ..Default::default() },
        ..Default::default()
    });
    started(s, 72.0)
}

fn sig(key: &str, value: f64) -> Signal {
    Signal::new(
        key,
        if key == "threadpool-waiting" { "Requests in this database without a worker" } else { key },
        value,
        SignalUnit::Count,
        SignalScope::SinceStartup,
    )
}

/// A signal the collector graded (it does for a server's own counters under load).
fn graded(key: &str, value: f64) -> Signal {
    sig(key, value).graded("under 10% is healthy".into(), SignalThresholds::AtLeast { watch: 10.0, bad: 25.0 })
}

fn fixture(name: &str) -> Snapshot {
    let text =
        std::fs::read_to_string(format!("{}/../../fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).expect("fixture");
    serde_json::from_str(&text).expect("snapshot")
}

#[test]
fn cached_entry_imbalance_is_named_without_claiming_the_cause_of_a_queue() {
    let mut snapshot = with_signals(culprit_portable_roster::engine_ids::MSSQL, vec![pending_grants_signal(6.0)]);
    crate::analysis::statement_grant_fixture::install(&mut snapshot);
    let findings = memory_grant(&snapshot);
    assert_eq!(findings.len(), 1);
    let finding = &findings[0];
    assert!(finding.title.contains("SELECT value FROM dbo.grant_input"));
    assert!(finding.summary.contains("2.0 GB") && finding.summary.contains("40.0 MB"));
    assert_eq!(finding.actionability, Actionability::Information);
    assert_eq!(finding.severity, Severity::Low);
    assert!(finding.queries.is_empty());
    assert_eq!(finding.impact.db_time_share, None);
    assert_eq!(finding.impact.time_ms_per_day, None);
    assert!(finding.fix.as_ref().unwrap().sql.is_none());
    assert_eq!(
        memory_queue(&snapshot)[0].title,
        "6 queries in this database were waiting for a memory grant when the scan ran"
    );
    snapshot.pressure.as_mut().unwrap().signals.clear();
    let independent = memory_grant(&snapshot).remove(0);
    assert_eq!(independent.severity, finding.severity);
    assert_eq!(independent.actionability, finding.actionability);
}

#[test]
fn network_and_memory_wait_totals_are_independent_of_retained_grant_counters() {
    let mut snapshot = with_signals(culprit_portable_roster::engine_ids::MSSQL, vec![]);
    crate::analysis::statement_grant_fixture::install(&mut snapshot);
    let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
    query.query_hash = Some("0x0123456789ABCDEF".into());
    query.waits = vec![WaitStat {
        mechanism: None,
        category: culprit_model::waits::WaitClass::Memory.category().into(),
        wait_type: None,
        wait_ms: Some(query.total_time_ms * 0.1),
        tasks: None,
    }];
    let grant = memory_grant(&snapshot).remove(0);
    assert!(grant.queries.is_empty());
    assert_eq!(grant.impact.db_time_share, None);
    assert_eq!(grant.impact.time_ms_per_day, None);

    let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
    let network = query.total_time_ms * 0.3;
    query.waits = vec![WaitStat {
        mechanism: None,
        category: "Network".into(),
        wait_type: None,
        wait_ms: Some(network),
        tasks: None,
    }];
    let findings = network_wait(&snapshot);
    assert_eq!(findings[0].impact.db_time_share, None);
    assert_eq!(findings[0].impact.time_ms_per_day, None);
    assert_eq!(
        findings[0].metrics.iter().find(|metric| metric.is("check.network_wait.metric.recorded")).unwrap().value,
        network
    );
}

// C4: the demo's 5.9 s of Memory waits over 4.6 hours is a share of almost nothing.
#[test]
fn memory_waits_need_an_amount_not_only_a_share() {
    let s = fixture("mssql-demo.json");
    let memory: f64 = s.waits.iter().filter(|w| w.category == "Memory").filter_map(|w| w.measured_wait_ms()).sum();
    assert!(memory > 5_000.0 && memory < 6_000.0);
    assert!(memory_queue(&s).is_empty(), "6% of waiting, but about a second an hour");

    // Twenty minutes an hour, a quarter of all waiting, in Query Store's window: a real queue.
    let mut s = fixture("mssql-demo.json");
    let hours = s.workload.as_ref().unwrap().window_hours.unwrap();
    let other: f64 = s.waits.iter().filter(|w| w.category != "Memory").filter_map(|w| w.measured_wait_ms()).sum();
    let planted = (20.0 * MINUTE_MS * hours).max(other / 3.0);
    s.waits.retain(|w| WaitClass::from_label(&w.category) != Some(WaitClass::Memory));
    s.waits.push(WaitStat {
        mechanism: None,
        category: culprit_model::waits::WaitClass::Memory.category().into(),
        wait_type: Some("Memory".into()),
        wait_ms: Some(planted),
        tasks: None,
    });
    let f = memory_queue(&s);
    assert_eq!(f[0].severity, Severity::High);
    // Query Store's Memory category mixes grants and allocations: no grant story without grant evidence.
    assert!(f[0].summary.contains("the totals don't say which"), "{}", f[0].summary);
    assert!(f[0].fix.as_ref().unwrap().summary.starts_with("Sample Where time goes"));
}

// C4: one query seen waiting once is a moment to watch, like THREADPOOL; RESOURCE_SEMAPHORE since the start
// tells the grant story, at most Medium.
#[test]
fn active_queues_require_one_current_database_count() {
    use culprit_model::MeasurementScope::{Database, Server};
    use culprit_model::resources::signal_id::{MEMORY_GRANTS_PENDING, THREADPOOL_WAITING};
    for key in [THREADPOOL_WAITING, MEMORY_GRANTS_PENDING] {
        let decide = |signals| {
            let mut s = with_signals(culprit_portable_roster::engine_ids::MSSQL, signals);
            s.waits.clear();
            if key == THREADPOOL_WAITING { worker_pressure(&s) } else { memory_queue(&s) }
        };
        let queue = |scope, basis, unit, value| Signal {
            measurement_scope: Some(basis),
            ..Signal::new(key, key, value, unit, scope)
        };
        let current = queue(SignalScope::Now, Database, SignalUnit::Count, 6.0);
        assert_eq!(decide(vec![current.clone()]).len(), 1);
        for unqualified in [
            queue(SignalScope::Cumulative, Database, SignalUnit::Count, 6.0),
            queue(SignalScope::SinceStartup, Database, SignalUnit::Count, 6.0),
            queue(SignalScope::Now, Server, SignalUnit::Count, 6.0),
            queue(SignalScope::Now, Database, SignalUnit::Milliseconds, 6.0),
            queue(SignalScope::Now, Database, SignalUnit::Count, 1.5),
        ] {
            assert!(decide(vec![unqualified.clone()]).is_empty(), "{key} {unqualified:?}");
            assert!(decide(vec![current.clone(), unqualified.clone()]).is_empty(), "{key} duplicate");
            assert!(decide(vec![unqualified, current.clone()]).is_empty(), "{key} reordered duplicate");
        }
    }
}

#[test]
fn resettable_worker_and_grant_wait_totals_do_not_borrow_server_uptime() {
    use culprit_model::resources::signal_id::{GRANT_WAIT_MS, THREADPOOL_WAIT_MS};
    let waits = [THREADPOOL_WAIT_MS, GRANT_WAIT_MS].map(|key| Signal {
        measurement_scope: Some(culprit_model::MeasurementScope::Database),
        ..Signal::new(key, key, 72.0 * 120_000.0, SignalUnit::Milliseconds, SignalScope::Cumulative)
    });
    let mut snapshot = with_signals(culprit_portable_roster::engine_ids::MSSQL, waits.to_vec());
    let owner = crate::analysis::test_engine_access(&snapshot).resolved();
    snapshot.server.set_platform_in(Some(culprit_model::platform::Platform::AzureSqlDatabase), owner).unwrap();
    snapshot.waits.clear();
    let pressure = snapshot.pressure.as_mut().unwrap();
    pressure.uptime_hours = Some(72.0);
    pressure.signals.iter_mut().for_each(|signal| signal.counted_from = None);
    assert!(worker_pressure(&snapshot).is_empty());
    assert!(memory_queue(&snapshot).is_empty());
}

#[test]
fn a_single_pending_grant_is_low_and_grant_history_is_at_most_medium() {
    let s = with_signals(culprit_portable_roster::engine_ids::MSSQL, vec![pending_grants_signal(1.0)]);
    let f = memory_queue(&s);
    assert_eq!((f[0].severity, f[0].confidence), (Severity::Low, Confidence::Low));
    assert!(f[0].caveats[0].starts_with("Seen once"));
    let mut s = with_signals(
        culprit_portable_roster::engine_ids::MSSQL,
        vec![startup_wait("grant-wait-ms", 72.0 * 30.0 * MINUTE_MS, MeasurementScope::Server)],
    );
    let f = memory_queue(&s);
    // The instance's totals, with nothing of this database's queueing: said, not graded on this database.
    assert!(f.is_empty());
    // On Azure SQL Database the instance is the database: the same history is this database's, at most Medium.
    s.server.platform = Some(culprit_model::platform::Platform::AzureSqlDatabase);
    s.pressure.as_mut().unwrap().signals[0].measurement_scope = Some(MeasurementScope::Database);
    let f = memory_queue(&s);
    assert_eq!(f[0].severity, Severity::Medium);
    assert!(
        f[0].title.starts_with("Queries waited 36 h for memory grants since SQL Server started 3 days ago"),
        "{}",
        f[0].title
    );
    assert!(f[0].summary.contains("RESOURCE_SEMAPHORE"));
    assert!(
        memory_queue(&with_signals(
            culprit_portable_roster::engine_ids::MSSQL,
            vec![startup_wait("grant-wait-ms", 30_000.0, MeasurementScope::Server)]
        ))
        .is_empty()
    );
}

/// One statement that this database sends with 900 different values.
fn literals() -> Vec<culprit_model::workload::QueryFamily> {
    vec![culprit_model::workload::QueryFamily {
        key: "0xAB".into(),
        sample: "SELECT * FROM orders WHERE id = 42".into(),
        variants: 900.0,
        executions: 900.0,
        total_time_ms: 9_000.0,
        cached_bytes: None,
        query_ids: Vec::new(),
    }]
}

#[test]
fn compile_pressure_needs_load_and_ratio() {
    let mut s = with_signals(
        culprit_portable_roster::engine_ids::MSSQL,
        vec![graded("compiles-per-batch", 31.0), sig("batch-requests", 120.0)],
    );
    // The server-wide ratio alone establishes no compilation problem in this database.
    assert!(compile_pressure(&s).is_empty());
    // This database sends one statement with different literal values: it's a likely source.
    s.query_families = literals();
    let f = compile_pressure(&s);
    assert!(f[0].title.contains("31% of batches (about 2.2K a minute)"), "{}", f[0].title);
    // Shared historical context does not attribute CPU cost to this database.
    assert_eq!(f[0].severity, Severity::Low);
    assert!(f[0].fix.as_ref().unwrap().sql.is_none());
    assert!(
        compile_pressure(&with_signals(
            culprit_portable_roster::engine_ids::MSSQL,
            vec![graded("compiles-per-batch", 31.0), sig("batch-requests", 1.0)]
        ))
        .is_empty()
    );
    assert!(
        compile_pressure(&with_signals(
            culprit_portable_roster::engine_ids::MSSQL,
            vec![graded("compiles-per-batch", 18.0)]
        ))
        .is_empty()
    );
}

// C3: on Azure the counters cover the server behind the database (its elastic pool's too) and the collector
// doesn't grade them; the check doesn't either.
#[test]
fn shared_compile_counters_raise_nothing() {
    let shared = Signal {
        healthy: Some(culprit_model::LocalizedText::engine("covers every database on this server, so it isn't graded")),
        ..sig("compiles-per-batch", 45.0)
    };
    let mut s = with_signals(culprit_portable_roster::engine_ids::MSSQL, vec![shared, sig("batch-requests", 300.0)]);
    s.query_families = literals();
    assert!(!compile_pressure(&s).is_empty());
    // Under an hour since the start there is no rate to judge.
    assert!(compile_pressure(&started(s.clone(), 0.4)).is_empty());
    {
        let server = &mut s.server;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
        let owner = roster.require(&server.engine).unwrap();
        server.set_platform_in(Some(culprit_model::platform::Platform::AzureSqlDatabase), owner).unwrap()
    };
    assert!(compile_pressure(&s).is_empty());
}

fn transaction(session: &str, seconds: f64) -> OpenTransaction {
    OpenTransaction {
        session: session.into(),
        seconds,
        program: Some("billing-worker".into()),
        activity: TransactionActivity::IdleInTransaction,
        holder: CleanupHolder::Session,
        ..OpenTransaction::default()
    }
}

#[test]
fn open_transactions_are_explained_per_engine() {
    for (engine, held, needle) in [
        (
            culprit_portable_roster::engine_ids::MSSQL,
            Some(3.0 * 1024.0 * 1024.0 * 1024.0),
            "this database's version store holds 3.0 GB",
        ),
        (culprit_portable_roster::engine_ids::POSTGRES, None, "VACUUM can't clean up"),
        (culprit_portable_roster::engine_ids::MYSQL, None, "check its locks and read view"),
    ] {
        let mut s = with_signals(engine.clone(), vec![]);
        let transaction = OpenTransaction { held_bytes: held, ..transaction("92", 3.0 * 3600.0) };
        if engine == culprit_portable_roster::engine_ids::POSTGRES {
            crate::analysis::retention_fixture::install(&mut s, transaction);
        } else {
            s.pressure.as_mut().unwrap().oldest_transaction = Some(transaction);
        }
        let f = held_cleanup(&s);
        assert!(f[0].title.contains(needle), "{engine:?}: {}", f[0].title);
        assert!(f[0].summary.contains("billing-worker"));
        assert_eq!(f[0].severity, Severity::High);
    }
}

// C2: InnoDB's history length is the whole server's and counts undo logs: it never makes a seconds-old
// transaction the culprit, and it isn't called this transaction's row versions.
#[test]
fn a_young_mysql_transaction_is_not_blamed_for_the_servers_history() {
    let mut s = with_signals(culprit_portable_roster::engine_ids::MYSQL, vec![sig("history-length", 2_100_000.0)]);
    s.pressure.as_mut().unwrap().oldest_transaction = Some(transaction("104", 2.0));
    assert!(held_cleanup(&s).is_empty());
    s.pressure.as_mut().unwrap().oldest_transaction =
        Some(OpenTransaction { database: Some("billing".into()), ..transaction("104", 2.0 * 3600.0) });
    let f = held_cleanup(&s);
    assert!(f[0].summary.contains("2.1M undo logs"), "{}", f[0].summary);
    assert!(f[0].summary.contains("It runs in database billing."));
    assert!(!f[0].title.contains("row versions for it"));
}

// C2: logged uncommitted work is observed; log growth still needs the native reuse reason.
// Name the version store only for a transaction that reads or makes row versions.
#[test]
fn sql_server_says_what_the_transaction_holds() {
    let mut s = with_signals(culprit_portable_roster::engine_ids::MSSQL, vec![]);
    s.pressure.as_mut().unwrap().oldest_transaction = Some(OpenTransaction {
        wrote: Some(true),
        activity: TransactionActivity::Running,
        ..transaction("71", 3600.0)
    });
    let f = held_cleanup(&s);
    assert!(f[0].title.contains("uncommitted changes"), "{}", f[0].title);
    assert!(f[0].summary.contains("Work logged in this database remains uncommitted."));
    assert!(f[0].summary.contains("the reuse wait that the server reports"));
    assert!(!f[0].summary.contains("version store"), "{}", f[0].summary);
}

// C2: what holds PostgreSQL's horizon may be a replication slot or a prepared transaction, each with its own fix.
#[test]
fn postgres_slots_and_prepared_transactions_get_their_own_fix() {
    let mut s = with_signals(culprit_portable_roster::engine_ids::POSTGRES, vec![]);
    crate::analysis::retention_fixture::install(
        &mut s,
        OpenTransaction {
            session: "standby_1".into(),
            activity: TransactionActivity::SlotInactive,
            holder: CleanupHolder::ReplicationSlot,
            xid_age: Some(150_000_000.0),
            ..OpenTransaction::default()
        },
    );
    let f = held_cleanup(&s);
    assert_eq!(f[0].title, "Replication slot standby_1 holds VACUUM back by 150.0M transactions");
    assert_eq!(f[0].severity, Severity::High);
    let fix = f[0].fix.as_ref().unwrap();
    assert!(fix.sql.is_none());
    assert!(fix.summary.contains("restore its progress"));
    assert!(fix.summary.contains("rebuilding the consumer"));
    crate::analysis::retention_fixture::install(
        &mut s,
        OpenTransaction {
            session: "tx-17".into(),
            seconds: 7200.0,
            activity: TransactionActivity::Prepared,
            holder: CleanupHolder::PreparedTransaction,
            xid_age: Some(40_000.0),
            ..OpenTransaction::default()
        },
    );
    let f = held_cleanup(&s);
    assert!(f[0].title.starts_with("Prepared transaction 'tx-17' has waited 2 h "), "{}", f[0].title);
    assert!(f[0].fix.as_ref().unwrap().sql.is_none(), "the retained XID is not the native prepared GID");
    // A slot only a few transactions behind holds nothing worth a finding.
    crate::analysis::retention_fixture::install(
        &mut s,
        OpenTransaction {
            session: "standby_2".into(),
            holder: CleanupHolder::ReplicationSlot,
            xid_age: Some(800.0),
            ..OpenTransaction::default()
        },
    );
    assert!(held_cleanup(&s).is_empty());
}

#[test]
fn connection_limits_for_postgres_and_mysql() {
    let f =
        worker_pressure(&with_signals(culprit_portable_roster::engine_ids::POSTGRES, vec![sig("connections", 92.0)]));
    assert_eq!(f[0].title, "The whole server's connections were at 92% of max_connections when scanned");
    assert!(
        worker_pressure(&with_signals(culprit_portable_roster::engine_ids::MYSQL, vec![sig("connections", 40.0)]))
            .is_empty()
    );
}

// C14: one peak since the start is a moment in the past: Low unless it was within the last day, and a peak above
// today's limit says the limit was lowered.
#[test]
fn a_connection_peak_since_startup_is_not_a_current_emergency() {
    let peak = |pct: f64, ago: f64| {
        worker_pressure(&with_signals(
            culprit_portable_roster::engine_ids::MYSQL,
            vec![sig("connections", 20.0), sig("max-used-connections", pct), sig("max-used-connections-ago", ago)],
        ))
    };
    let f = peak(104.0, 9.0 * 86_400.0);
    assert_eq!(f[0].severity, Severity::Low);
    assert!(f[0].title.starts_with("MySQL reached its connection limit once, 9.0 days ago"), "{}", f[0].title);
    assert!(f[0].summary.contains("the limit was lowered after that"));
    assert_eq!(peak(100.0, 3600.0)[0].severity, Severity::Low);
}

// C14: THREADPOOL totals since the start are said as totals, at most Medium; a queue seen now is High; one or two
// requests seen once are Low.
#[test]
fn threadpool_waits_since_startup_are_totals_not_rates() {
    let mut s = with_signals(
        culprit_portable_roster::engine_ids::MSSQL,
        vec![startup_wait("threadpool-wait-ms", 72.0 * 120_000.0, MeasurementScope::Server)],
    );
    assert!(worker_pressure(&s).is_empty(), "another database may account for the instance totals");
    {
        let server = &mut s.server;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
        let owner = roster.require(&server.engine).unwrap();
        server.set_platform_in(Some(culprit_model::platform::Platform::AzureSqlDatabase), owner).unwrap()
    };
    s.pressure.as_mut().unwrap().signals[0].measurement_scope = Some(MeasurementScope::Database);
    let f = worker_pressure(&s);
    assert_eq!(f[0].severity, Severity::Medium);
    assert!(
        f[0].title.starts_with("Requests waited 2 h 24 min for a worker thread since SQL Server started 3 days ago"),
        "{}",
        f[0].title
    );
    assert!(f[0].summary.contains("the counters don't say when"));
    let f =
        worker_pressure(&with_signals(culprit_portable_roster::engine_ids::MSSQL, vec![threadpool_now_signal(2.0)]));
    assert_eq!((f[0].severity, f[0].confidence), (Severity::Low, Confidence::Low));
    let f =
        worker_pressure(&with_signals(culprit_portable_roster::engine_ids::MSSQL, vec![threadpool_now_signal(6.0)]));
    assert_eq!(f[0].severity, Severity::Medium);
    assert!(f[0].title.contains("THREADPOOL"));
    // Under an hour since the start, a total is no rate: nothing to grade unless someone is waiting now.
    let mut s = with_signals(
        culprit_portable_roster::engine_ids::MSSQL,
        vec![startup_wait("threadpool-wait-ms", 900_000.0, MeasurementScope::Server)],
    );
    s.server.platform = Some(culprit_model::platform::Platform::AzureSqlDatabase);
    s.pressure.as_mut().unwrap().signals[0].measurement_scope = Some(MeasurementScope::Database);
    assert!(!worker_pressure(&s).is_empty());
    assert!(worker_pressure(&started(s, 0.5)).is_empty());
}

#[test]
fn network_waits_preserve_counted_rows_without_inferring_result_consumption() {
    let mut s = snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    let q = &mut s.workload.as_mut().unwrap().queries[0];
    q.waits = vec![WaitStat {
        mechanism: None,
        category: culprit_model::waits::WaitClass::Network.category().into(),
        wait_type: Some("Network IO".into()),
        wait_ms: Some(q.total_time_ms * 0.6),
        tasks: None,
    }];
    q.rows = Some(q.executions * 80_000.0);
    let f = network_wait(&s);
    assert!(f[0].title.contains("80K counted rows per execution"), "{}", f[0].title);
    assert!(!f[0].title.contains('%') && !f[0].title.contains("while sending"), "{}", f[0].title);
    assert_eq!(f[0].metrics.iter().find(|metric| metric.is("check.network_wait.metric.rows")).unwrap().value, 80_000.0);
}

fn samples(pick: impl Fn(usize) -> (f64, f64)) -> Vec<ResourceSample> {
    (0..240)
        .map(|i| {
            let (log, workers) = pick(i);
            ResourceSample {
                measurement: None,
                data_io_accounting: culprit_model::resources::DataIoAccounting::DataFiles,
                at: format::iso_from_epoch(format::epoch_seconds("2026-10-11T10:00:15Z").unwrap() + i as f64 * 15.0),
                cpu_pct: Some(30.0),
                data_io_pct: Some(10.0),
                log_write_pct: Some(log),
                memory_pct: Some(80.0),
                workers_pct: Some(workers),
            }
        })
        .collect()
}

#[test]
fn tier_limits_from_resource_samples() {
    let mut s = snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    s.resources = samples(|i| (if i % 5 < 2 { 99.0 } else { 40.0 }, 5.0));
    let f = tier_limit(&s);
    assert_eq!(f.len(), 1);
    // A full hour of dense 15-second samples.
    assert!(
        f[0].title.starts_with("Log writes reached 95% of the tier's limit in 40% of samples over the last 60 minutes"),
        "{}",
        f[0].title
    );
    assert!(f[0].summary.contains("wait rather than fail"));
    // Minutes of samples (after a failover or a resume) aren't a real part of the hour: no finding.
    s.resources.truncate(8);
    assert!(tier_limit(&s).is_empty());
}

// C18: at the worker limit Azure refuses requests (error 10928); the finding says so in its title and summary.
#[test]
fn the_worker_limit_refuses_requests() {
    let mut s = snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    s.resources = samples(|i| (10.0, if i % 2 == 0 { 100.0 } else { 60.0 }));
    let f = tier_limit(&s);
    assert!(f[0].title.starts_with("Worker threads reached 95%"), "{}", f[0].title);
    assert!(f[0].summary.contains("alone do not prove throttling or failed requests occurred"));
    assert!(f[0].summary.contains("refuses new requests with error 10928"));
    assert!(!f[0].summary.contains("rather than fail"));
}

#[test]
fn forced_checkpoints_name_every_cause() {
    let f = checkpoint_pressure(&with_signals(
        culprit_portable_roster::engine_ids::POSTGRES,
        vec![sig("checkpoints-requested", 62.0), sig("checkpoints", 50.0)],
    ));
    assert!(f[0].title.starts_with("62% of the server's recorded checkpoints were requested rather than timed"));
    assert!(f[0].summary.contains("a manual CHECKPOINT, a base backup or CREATE DATABASE"));
}

#[test]
fn registered_worker_and_checkpoint_findings_share_live_and_replay_assessment() {
    use crate::retained_synthesis::report_parts::{ReportInput, ReportPartsBuilder};
    use crate::synthesis_report::RetainedReportParts;

    let mut snapshot = with_signals(
        culprit_portable_roster::engine_ids::POSTGRES,
        vec![sig("connections", 92.0), sig("checkpoints-requested", 62.0), sig("checkpoints", 50.0)],
    );
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let contributions = culprit_check_kit::Contributions::default();
    let pipeline = crate::analysis::Pipeline::builtin();
    let live = |snapshot| pipeline.run_with_contributions(snapshot, &roster, owner, &contributions).unwrap();
    let replay = |snapshot| {
        culprit_protocol::assemble_report::<RetainedReportParts, _>(
            ReportInput { snapshot, roster: &roster, owner, contributions: &contributions },
            |input| pipeline.build(input),
        )
        .unwrap()
    };
    let relevant = |report: &crate::Report| {
        report
            .findings
            .iter()
            .filter(|finding| matches!(finding.check.as_str(), "worker-pressure" | "checkpoint-pressure"))
            .map(|finding| serde_json::to_value(finding).unwrap())
            .collect::<Vec<_>>()
    };
    let selected = relevant(&live(snapshot.clone()));
    assert_eq!(selected.len(), 2);
    assert_eq!(selected, relevant(&replay(snapshot.clone())));

    snapshot.pressure = None;
    for report in [live(snapshot.clone()), replay(snapshot)] {
        assert!(relevant(&report).is_empty());
        for id in ["worker-pressure", "checkpoint-pressure"] {
            let assessment = report.assessments.iter().find(|assessment| assessment.check == id).unwrap();
            assert_eq!(assessment.status, culprit_model::check_evidence::CheckStatus::Unavailable);
        }
    }
}

// C15: 61 waits an hour of half a second each is half a minute an hour: not a finding. What counts is the time,
// the server's, since startup: at most Medium.
#[test]
fn row_lock_waits_are_graded_on_time_and_said_to_be_server_wide() {
    let hourly = |n: f64| Signal { unit: SignalUnit::PerHour, ..sig("row-lock-waits", n) };
    let quiet =
        with_signals(culprit_portable_roster::engine_ids::MYSQL, vec![hourly(61.0), sig("row-lock-avg", 510.0)]);
    assert!(row_lock_waits(&quiet).is_empty());
    let mut s = with_signals(
        culprit_portable_roster::engine_ids::MYSQL,
        vec![hourly(340.0), sig("row-lock-avg", 1200.0), sig("row-lock-time", 72.0 * 340.0 * 1200.0)],
    );
    let f = row_lock_waits(&s);
    assert!(f[0].title.starts_with("Transactions on this server waited"), "{}", f[0].title);
    assert!(f[0].title.contains("since MySQL started 3 days ago, 1.2 s each on average"), "{}", f[0].title);
    assert!(f[0].summary.contains("across the whole server"));
    assert!(f[0].severity <= Severity::Medium);
    // 340 waits an hour of 1.2 s is nearly seven minutes an hour, but no statement of this database waits on
    // locks: the server's other databases are the likelier source, so it stays Low.
    assert!(
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::support::app_queries_in(
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        }
        .all(|q| q.waits.iter().all(|w| WaitClass::classify(&w.category) != WaitClass::Lock))
    );
    assert_eq!(f[0].severity, Severity::Low);
    assert!(f[0].caveats[0].contains("whole server"));
    // Under an hour of counters there is no rate.
    s.pressure.as_mut().unwrap().uptime_hours = Some(0.5);
    assert!(row_lock_waits(&s).is_empty());
}

#[test]
fn mysql_row_lock_attribution_uses_the_admitted_statement_and_isolation() {
    let mut snapshot = with_signals(
        culprit_portable_roster::engine_ids::MYSQL,
        vec![sig("row-lock-waits", 10_000.0), sig("row-lock-avg", 1_000.0), sig("row-lock-time", 10_000_000.0)],
    );
    let workload = snapshot.workload.as_mut().unwrap();
    let query = &mut workload.queries[0];
    query.text = "SELECT order_id FROM orders".into();
    query.total_time_ms = 1_000.0;
    query.waits = vec![crate::WaitStat {
        mechanism: None,
        category: culprit_model::waits::WaitClass::Lock.category().into(),
        wait_type: None,
        wait_ms: Some(800.0),
        tasks: None,
    }];
    let query_id = query.id.clone();
    workload.queries.truncate(1);
    snapshot.settings.retain(|setting| {
        !["transaction_isolation", "tx_isolation"].contains(&setting.name.to_ascii_lowercase().as_str())
    });
    let config = |value: &str| culprit_model::catalog::Setting {
        name: "transaction_isolation".into(),
        value: value.into(),
        default_value: None,
        scope: "server".into(),
    };
    snapshot.settings.push(config("REPEATABLE-READ"));
    assert!(row_lock_waits(&snapshot)[0].queries.is_empty());
    *snapshot.settings.last_mut().unwrap() = config("SERIALIZABLE");
    let findings = row_lock_waits(&snapshot);
    assert_eq!(findings[0].queries[0].id, query_id);
}

#[test]
fn measured_zero_query_waits_do_not_shorten_the_clock_of_server_memory_waits() {
    let mut s = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    s.workload.as_mut().unwrap().window_hours = Some(1.0);
    s.workload.as_mut().unwrap().queries[0].waits = vec![crate::WaitStat {
        mechanism: None,
        category: culprit_model::waits::WaitClass::Lock.category().into(),
        wait_type: None,
        wait_ms: Some(0.0),
        tasks: None,
    }];
    use culprit_check_kit::wait_policy::DatabaseWaitWindow;
    let window = |snapshot: &Snapshot, counted| {
        let pair = snapshot.checked_pair().unwrap();
        let supplied = culprit_check_kit::Contributions::default();
        let engine = crate::analysis::checks::signals::test_access(snapshot).resolved();
        let scan =
            culprit_check_kit::Scan::open(pair.base(), engine, &supplied, crate::engines::builtin_analysis_policies())
                .unwrap();
        DatabaseWaitWindow::for_scan(&scan, counted)
    };
    assert_eq!(window(&s, Some(100.0)), DatabaseWaitWindow::SinceStart(Some(100.0)));
    let query = &mut s.workload.as_mut().unwrap().queries[0];
    query.waits[0].wait_ms = Some(500.0);
    query.text = "SELECT * FROM sys.dm_exec_requests".into();
    assert_eq!(window(&s, Some(100.0)), DatabaseWaitWindow::SinceStart(Some(100.0)));
    s.workload.as_mut().unwrap().queries[0].text = "SELECT * FROM shop.orders".into();
    assert_eq!(window(&s, Some(100.0)), DatabaseWaitWindow::Workload(Some(1.0)));
    s.workload.as_mut().unwrap().window_hours = Some(0.5);
    assert_eq!(window(&s, Some(100.0)), DatabaseWaitWindow::Workload(None));
}

#[test]
fn mixed_retention_horizons_produce_separate_data_and_catalog_evidence() {
    use culprit_postgres_knowledge::retention::{CleanupHorizon, RetentionHorizon};
    let mut snapshot = with_signals(culprit_portable_roster::engine_ids::POSTGRES, vec![]);
    crate::analysis::retention_fixture::install(
        &mut snapshot,
        OpenTransaction {
            session: "mixed-consumer".into(),
            holder: CleanupHolder::ReplicationSlot,
            activity: TransactionActivity::SlotInactive,
            xid_age: Some(2_000_000.0),
            ..Default::default()
        },
    );
    let retention = postgres::scan::retention_mut(&mut snapshot).unwrap();
    retention.holders[0].horizons.push(RetentionHorizon {
        protects: vec![CleanupHorizon::Catalog, CleanupHorizon::SharedCatalog],
        native_name: "catalog_xmin".into(),
        native_value: "90".into(),
        transactions_behind: Some(Counter::new(150_000_000)),
    });
    let findings = held_cleanup(&snapshot);
    assert_eq!(findings.len(), 2);
    let data = findings.iter().find(|finding| finding.facts.cleanup_horizon == Some(CleanupHorizon::Data)).unwrap();
    let catalog =
        findings.iter().find(|finding| finding.facts.cleanup_horizon == Some(CleanupHorizon::Catalog)).unwrap();
    assert!(data.title.contains("2.0M transactions"));
    assert!(catalog.title.contains("150.0M transactions"));
    assert_ne!(data.id, catalog.id);
    assert_eq!(data.facts.cleanup_retention_key, catalog.facts.cleanup_retention_key);
    assert!(data.queries.is_empty() && catalog.queries.is_empty(), "retainer context never invents code ownership");
}

#[test]
fn tied_and_partial_retainers_remain_explicit_without_pid_termination_sql() {
    use culprit_model::coverage::SourceState;
    let mut snapshot = with_signals(culprit_portable_roster::engine_ids::POSTGRES, vec![]);
    let first = OpenTransaction { xid_age: Some(5_000_000.0), ..transaction("42", 3600.0) };
    crate::analysis::retention_fixture::install(&mut snapshot, first);
    let second = crate::analysis::retention_fixture::observation(
        &snapshot,
        &OpenTransaction { xid_age: Some(5_000_000.0), ..transaction("43", 3600.0) },
    );
    let retention = postgres::scan::retention_mut(&mut snapshot).unwrap();
    retention.holders.push(second);
    retention.sources[0].state = SourceState::Partial;
    let findings = held_cleanup(&snapshot);
    assert_eq!(findings.len(), 2);
    assert!(findings.iter().all(|finding| finding.facts.cleanup_visibility_complete == Some(false)
        && finding.facts.cleanup_tied_holders == Some(2)));
    assert!(findings.iter().all(|finding| finding.fix.as_ref().unwrap().sql.is_none()));
    assert!(findings.iter().all(|finding| finding.summary.contains("other retainers may be missing")
        && finding.summary.contains("this horizon: 2")));
    postgres::scan::retention_mut(&mut snapshot).unwrap().sources[0].state = SourceState::Unavailable;
    assert!(
        held_cleanup(&snapshot).is_empty(),
        "contradictory unavailable-source rows cannot establish a native diagnosis"
    );
}

#[test]
fn a_partial_recovery_horizon_remains_observed_context_without_exclusive_cleanup_advice() {
    let mut snapshot = with_signals(culprit_portable_roster::engine_ids::POSTGRES, vec![]);
    crate::analysis::retention_fixture::install(
        &mut snapshot,
        OpenTransaction { xid_age: Some(5_000_000.0), ..transaction("42", 7200.0) },
    );
    postgres::scan::retention_mut(&mut snapshot).unwrap().sources[0].state =
        culprit_model::coverage::SourceState::Partial;
    let findings = held_cleanup(&snapshot);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].facts.cleanup_visibility_complete, Some(false));
    assert!(findings[0].summary.contains("other retainers may be missing"));
    assert!(findings[0].fix.as_ref().unwrap().sql.is_none());
    assert!(findings[0].queries.is_empty());
}

#[test]
fn registered_cleanup_uses_the_same_qualified_horizon_on_scan_and_replay() {
    use crate::retained_synthesis::report_parts::{ReportInput, ReportPartsBuilder};
    use crate::synthesis_report::RetainedReportParts;
    use culprit_postgres_knowledge::retention::CleanupHorizon;

    let mut snapshot = with_signals(culprit_portable_roster::engine_ids::POSTGRES, vec![]);
    crate::analysis::retention_fixture::install(
        &mut snapshot,
        OpenTransaction { xid_age: Some(5_000_000.0), ..transaction("42", 7200.0) },
    );
    let retention = postgres::scan::retention_mut(&mut snapshot).unwrap();
    retention.sources[0].state = culprit_model::coverage::SourceState::Partial;

    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let contributions = culprit_check_kit::Contributions::default();
    let pipeline = crate::analysis::Pipeline::builtin();
    let replay = |snapshot| {
        culprit_protocol::assemble_report::<RetainedReportParts, _>(
            ReportInput { snapshot, roster: &roster, owner, contributions: &contributions },
            |input| pipeline.build(input),
        )
        .unwrap()
    };
    let live = pipeline.run_with_contributions(snapshot.clone(), &roster, owner, &contributions).unwrap();
    let retained = replay(snapshot.clone());
    let cleanup = |findings: &[Finding]| {
        findings
            .iter()
            .filter(|finding| finding.facts.refine_role == Some(culprit_model::finding::FindingRole::HeldCleanup))
            .cloned()
            .collect::<Vec<_>>()
    };
    let live = cleanup(&live.findings);
    let retained = cleanup(&retained.findings);
    assert_eq!(live.len(), 1);
    assert_eq!(serde_json::to_value(&retained).unwrap(), serde_json::to_value(&live).unwrap());
    assert_eq!(live[0].facts.cleanup_horizon, Some(CleanupHorizon::Data));
    assert_eq!(live[0].facts.cleanup_visibility_complete, Some(false));
    assert!(live[0].fix.as_ref().unwrap().sql.is_none());

    postgres::scan::set_retention(&mut snapshot, None).unwrap();
    assert!(cleanup(&replay(snapshot).findings).is_empty());
}
