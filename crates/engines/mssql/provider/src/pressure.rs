//! Pressure signals and the "right now" wait sample: performance counters, wait totals, request queues and the oldest open
//! transaction. Read-only and tagged; a read that fails leaves its signal out.

pub(crate) use culprit_mssql_knowledge::resources::scan_pressure::signals::{
    compilation_waiting_signal, counter_signals, oldest_transaction_signal, pending_grants_signal, resource_signals,
    sampled_signals, threadpool_now_signal, version_store_signal, wait_total_signals,
};
use std::time::{Duration, Instant, SystemTime};

use culprit_model::{Coverage, format, t, waits::WaitStat};

use crate::probe::Probe;
use crate::read::{NativeRead, ReadError, ReadSession};
use crate::sources;
use crate::waits;
use culprit_model::waits::WaitSample;

async fn counters<R: NativeRead>(reader: &mut R) -> culprit_model::Result<crate::performance::PerformanceRead> {
    crate::performance::read(reader, crate::performance::MAX_COUNTERS).await
}

pub(crate) use culprit_mssql_knowledge::resources::scan_pressure::PressureReadings as PressureReading;
/// Signals, waits and the oldest open transaction. Each read is independent, through `sources::read`: a failure is a
/// note in the coverage returned.
pub(crate) struct CollectedPressure {
    pub pressure: PressureReading,
    pub waits: Vec<WaitStat>,
    pub coverage: Coverage,
    pub cleanup: culprit_mssql_knowledge::cleanup::capture::ScanCleanup,
    pub compiler_gateways: Option<Vec<culprit_mssql_knowledge::request_work::compiler::GatewaySample>>,
}

pub(crate) async fn collect(pool: std::sync::Arc<crate::conn::Pool>, probe: &Probe) -> CollectedPressure {
    let azure = probe.is_azure_sql_database();
    let history = history(pool.clone(), azure).await;
    let mut captured = project_history(probe, history);
    let p = &mut captured.pressure;
    let coverage = &mut captured.coverage;
    p.base.signals.extend(crate::queues::application(pool.clone(), probe, coverage).await);
    if let Some(compilers) = crate::compiler_gateways::collect(pool.clone(), probe, coverage).await {
        p.base.signals.extend(compilers.signals);
        captured.compiler_gateways = Some(compilers.samples);
    }
    if let Some(topology) = crate::processors::collect(pool.clone(), probe, coverage).await {
        (p.base.cpus, p.base.numa_nodes) = topology.application();
        if let Some(cpu) = topology.into_cpu_counters() {
            p.resource_counters.get_or_insert_with(Vec::new).push(cpu);
        }
    }
    let version_store = crate::version_store::application(pool.clone(), probe, coverage).await;
    if let Some(bytes) = version_store.tempdb_bytes {
        p.base.signals.push(version_store_signal(bytes));
    }
    p.base.signals.extend(version_store.persistent_signal());
    let transactions =
        crate::open_transactions::collect(pool, probe, coverage, version_store.tempdb_cleanup_context()).await;
    p.base.oldest_transaction = transactions.oldest;
    if let Some(seconds) = p.base.oldest_transaction.as_ref().map(|transaction| transaction.seconds) {
        p.base.signals.push(oldest_transaction_signal(seconds));
    }
    captured.cleanup = culprit_mssql_knowledge::cleanup::capture::ScanCleanup {
        persistent_versions: version_store.persistent,
        transactions: transactions.cleanup,
    };
    captured
}

struct HistoryRead {
    waits: culprit_model::Result<Vec<culprit_mssql_knowledge::activity::WaitSample>>,
    counters: culprit_model::Result<crate::performance::PerformanceRead>,
    wait_context: Option<culprit_protocol::ObservationReadContext>,
}

fn project_history(probe: &Probe, history: HistoryRead) -> CollectedPressure {
    let azure = probe.is_azure_sql_database();
    // Probe uses another pooled owner. Neither it nor these native rows establishes the counter lifetime.
    let mut pressure = PressureReading::default();
    let p = &mut pressure;
    let mut coverage = Coverage::default();
    let permission = |error: culprit_model::Error| {
        if error.code == culprit_model::ErrorCode::PermissionDenied {
            error.with_hint(probe.grant_hint())
        } else {
            error
        }
    };
    let native_waits = history.waits.map_err(permission);
    let native_counters = history.counters.map_err(permission);
    p.wait_counters = Some(wait_snapshot(native_waits.as_ref(), history.wait_context));
    if let Some(counters) = coverage.read(&sources::LOGINS, native_counters.clone()) {
        let values = crate::performance::application(&counters.sample.counters);
        p.base.signals.extend(crate::signals::connection_reuse_signals(
            values.get("Logins/sec").copied(),
            values.get("Connection Reset/sec").copied(),
            azure,
        ));
    }
    if let Some(counters) = coverage.read(&sources::PERFORMANCE_COUNTERS, native_counters) {
        coverage.completed(&sources::PERFORMANCE_COUNTERS, counters.native_rows);
        p.base.signals.extend(counter_signals(&crate::performance::application(&counters.sample.counters), azure));
        p.resource_counters = Some(vec![counters.sample]);
    }
    let categories = if let Some(rows) = coverage.read_rows(&sources::WAITS, native_waits.clone()) {
        coverage.delivered(culprit_model::Capability::WaitStats);
        waits::categories(&waits::totals(&rows))
    } else {
        Vec::new()
    };
    if let Some(rows) = coverage.read_rows(&sources::WAIT_TOTALS, native_waits) {
        p.base.signals.extend(wait_total_signals(&waits::totals(&rows), azure));
    }
    CollectedPressure { pressure, waits: categories, coverage, cleanup: Default::default(), compiler_gateways: None }
}

fn wait_snapshot(
    rows: std::result::Result<&Vec<culprit_mssql_knowledge::activity::WaitSample>, &culprit_model::Error>,
    context: Option<culprit_protocol::ObservationReadContext>,
) -> culprit_mssql_knowledge::resources::scan_pressure::WaitCounterRead {
    use culprit_model::StateSourceCoverage;
    use culprit_protocol::CollectionStop;
    let (coverage, observations) = match rows {
        Ok(rows) => (StateSourceCoverage::collected(sources::WAITS.name.into(), rows.len() as u32), rows.clone()),
        Err(error) => (
            StateSourceCoverage::unavailable(
                sources::WAITS.name.into(),
                error.code,
                Some(CollectionStop::from_error(error)),
            ),
            Vec::new(),
        ),
    };
    culprit_mssql_knowledge::resources::scan_pressure::WaitCounterRead { context, coverage, observations }
}

/// Every projection uses one native wait snapshot, published only after its owner confirms close.
async fn history(pool: std::sync::Arc<crate::conn::Pool>, azure: bool) -> HistoryRead {
    let mut reader = ReadSession::new(pool, culprit_protocol::CollectionBudget::default());
    history_from(&mut reader, azure).await
}

async fn history_from<R: NativeRead>(reader: &mut R, azure: bool) -> HistoryRead {
    let scope = if azure { waits::Scope::Database } else { waits::Scope::Server };
    let from = SystemTime::now();
    let waits = waits::read(reader, scope, crate::waits::MAX_WAIT_TYPES).await.map_err(ReadError::into_error);
    let until = SystemTime::now();
    // Only acquisition is timed here. No later pooled Probe supplies a native clock, reset or member.
    let wait_context = culprit_protocol::ObservationReadContext::collector(from, until).ok();
    let counters = match &waits {
        Err(error) if crate::read::stops_remaining_reads(error) => Err(error.clone()),
        _ => counters(reader).await,
    };
    if reader.close().await == culprit_protocol::SourceShutdown::Unconfirmed {
        let error = culprit_protocol::CollectionStop::CancellationUnconfirmed.error();
        return HistoryRead { waits: Err(error.clone()), counters: Err(error), wait_context };
    }
    HistoryRead { waits, counters, wait_context }
}

/// Two readings of wait totals and counters `seconds` apart; the difference is what happened in between.
pub(crate) async fn sample<R: NativeRead>(
    reader: &mut R,
    azure: bool,
    seconds: u32,
) -> culprit_model::Result<WaitSample> {
    let scope = if azure { waits::Scope::Database } else { waits::Scope::Server };
    let started = Instant::now();
    let taken_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let first = waits::read(reader, scope, crate::waits::MAX_WAIT_TYPES).await.map_err(ReadError::into_error)?;
    let counters_before = crate::performance::read(reader, crate::performance::MAX_COUNTERS).await?;
    tokio::time::sleep(Duration::from_secs(u64::from(seconds))).await;
    let second = waits::read(reader, scope, crate::waits::MAX_WAIT_TYPES).await.map_err(ReadError::into_error)?;
    let counters_after = crate::performance::read(reader, crate::performance::MAX_COUNTERS).await?;
    let elapsed = started.elapsed().as_secs_f64().max(1.0);

    let deltas = waits::deltas(&first, &second)?;
    let (wait_total, signal_total) =
        deltas.values().fold((0.0, 0.0), |(wait, signal), (ms, signal_ms, _)| (wait + ms, signal + signal_ms));
    let categories = waits::categories(&deltas);

    let rates =
        crate::performance::sampled_rates(&counters_before.sample.counters, &counters_after.sample.counters, elapsed);
    let rate = |name: &str| rates.get(name).copied();
    let signals = sampled_signals(rate, signal_total, wait_total, azure);
    let view = if azure { "sys.dm_db_wait_stats" } else { "sys.dm_os_wait_stats" };
    Ok(WaitSample {
        engine: culprit_mssql_knowledge::ID,
        taken_at,
        seconds: elapsed,
        method: sample_method(view, seconds),
        total_ms: wait_total,
        categories,
        signals,
        active_sessions: None,
        notes: sample_notes(azure),
    })
}

/// How a sample was taken: two readings of `view`, `seconds` apart.
pub(crate) fn sample_method(view: &str, seconds: u32) -> String {
    t!("provider.mssql.sample.method", view = view, seconds = format::digits(seconds.to_string()))
}

/// What a sample's reader should know: on SQL Server the wait counters are the whole instance's.
pub(crate) fn sample_notes(azure: bool) -> Vec<String> {
    if azure { Vec::new() } else { vec![t!("provider.mssql.sample.instance_wide")] }
}

#[cfg(test)]
mod tests {
    use culprit_model::{
        SignalScope,
        resources::{Signal, SignalStatus},
    };
    use culprit_mssql_knowledge::resources::scan_pressure::signals::scheduling_share;
    use std::collections::HashMap;

    use super::*;
    mod lifetimes;
    mod wait_counters;

    fn counters(ple: f64) -> HashMap<String, f64> {
        HashMap::from([
            ("Batch Requests/sec".to_string(), 7_200_000.0),
            ("SQL Compilations/sec".to_string(), 3_600_000.0),
            ("SQL Re-Compilations/sec".to_string(), 0.0),
            ("Page life expectancy".to_string(), ple),
        ])
    }

    fn signal<'a>(signals: &'a [Signal], key: &str) -> &'a Signal {
        signals.iter().find(|s| s.key == key).expect(key)
    }

    #[test]
    fn a_short_page_life_is_recorded_without_a_driver_grade() {
        let signals = counter_signals(&counters(44.0), false);
        let life = signal(&signals, "page-life");
        assert_eq!((life.label.as_str(), life.status), ("Page life expectancy", SignalStatus::Info));
        assert!(
            life.healthy_message.as_ref().unwrap().render().starts_with("how long a page stays in memory once read")
        );
        assert_eq!(signal(&signals, "compiles-per-batch").status, SignalStatus::Info);
        assert!(
            signal(&signals, "compiles-per-batch")
                .healthy_message
                .as_ref()
                .unwrap()
                .render()
                .contains("counter lifetime is unknown")
        );
    }

    // On Azure SQL Database the counters are the server process's, shared by the elastic pool: context, never graded.
    #[test]
    fn azure_counters_are_the_whole_servers_and_never_graded() {
        let signals = counter_signals(&counters(44.0), true);
        for key in ["page-life", "compiles-per-batch", "recompiles-per-batch"] {
            let s = signal(&signals, key);
            assert_eq!(s.status, SignalStatus::Info, "{key}");
            assert!(s.label.ends_with("(whole server)"), "{}", s.label);
            assert!(s.healthy_message.as_ref().unwrap().render().contains("every database on the server"), "{key}");
        }
    }

    // SQL Compilations/sec counts recompiles too: plan reuse is judged on first compiles only.
    #[test]
    fn recompiles_are_not_counted_as_new_plans() {
        let mut c = counters(400.0);
        c.insert("SQL Re-Compilations/sec".into(), 1_800_000.0);
        let signals = counter_signals(&c, false);
        assert_eq!(signal(&signals, "compiles-per-batch").value, 25.0);
        assert_eq!(signal(&signals, "recompiles-per-batch").value, 25.0);
    }
    #[test]
    fn unknown_recompile_counts_cannot_be_substituted_with_zero_for_compile_ratios() {
        let mut counts = counters(400.0);
        counts.remove("SQL Re-Compilations/sec");
        let signals = counter_signals(&counts, false);
        assert!(
            !signals.iter().any(|signal| matches!(signal.key.as_str(), "compiles-per-batch" | "recompiles-per-batch"))
        );
        let signals = sampled_signals(|name| counts.get(name).copied(), 0.0, 0.0, false);
        assert!(!signals.iter().any(|signal| signal.key == "compiles-per-batch"));
    }

    #[test]
    fn aggregate_resource_counters_need_individual_samples_before_a_pressure_verdict() {
        let calm = resource_signals(&crate::resources::Summary {
            data_io_accounting: culprit_model::resources::DataIoAccounting::DataFiles,
            data_io: Some(0.0),
            data_io_peak: Some(3.0),
            memory: Some(0.4),
        });
        assert_eq!(signal(&calm, "data-io").status, SignalStatus::Info);
        assert!(signal(&calm, "data-io").healthy_message.as_ref().unwrap().render().contains("peak 3.0%"));
        assert_eq!(signal(&calm, "memory-use").status, SignalStatus::Info);
        assert_eq!(
            signal(
                &resource_signals(&crate::resources::Summary {
                    data_io_accounting: culprit_model::resources::DataIoAccounting::DataFiles,
                    data_io: Some(85.0),
                    data_io_peak: Some(100.0),
                    memory: Some(90.0)
                }),
                "data-io"
            )
            .status,
            SignalStatus::Info
        );
    }

    #[test]
    fn scheduling_share_alone_never_claims_cpu_pressure() {
        for scope in [SignalScope::SinceStartup, SignalScope::Sampled] {
            assert_eq!(scheduling_share(99.0, 100.0, scope).status, SignalStatus::Info);
        }
    }
    #[tokio::test]
    async fn a_failed_counter_read_stops_sampling_without_waiting_or_sending_more_queries() {
        use crate::{read::ReadError, resources::test_support::FakeRead};
        use culprit_protocol::CollectionStop;
        for reason in [CollectionStop::TimedOut, CollectionStop::Cancelled, CollectionStop::CancellationUnconfirmed] {
            let mut reader = FakeRead::new(vec![
                Ok(vec![crate::waits::tests::row("WRITELOG", 10)]),
                Err(ReadError::Stopped(reason)),
            ]);
            let result = tokio::time::timeout(Duration::from_millis(50), sample(&mut reader, true, 60)).await.unwrap();
            assert_eq!(CollectionStop::from_error(&result.err().unwrap()), reason);
            assert_eq!(reader.calls.len(), 2);
        }
    }
    #[tokio::test]
    async fn a_failed_second_counter_read_cannot_publish_a_complete_wait_sample() {
        use crate::{read::ReadError, resources::test_support::FakeRead};
        use culprit_protocol::CollectionStop;
        let mut reader = FakeRead::new(vec![
            Ok(vec![crate::waits::tests::row("WRITELOG", 10)]),
            Ok(vec![crate::performance::tests::row()]),
            Ok(vec![crate::waits::tests::row("WRITELOG", 20)]),
            Err(ReadError::Stopped(CollectionStop::TimedOut)),
        ]);
        let error = sample(&mut reader, true, 0).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
        assert_eq!(reader.calls.len(), 4);
    }
}
