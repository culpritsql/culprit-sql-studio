//! Keep native wait sampling on the same connection across the requested delay.
use crate::read::NativeRead;
use culprit_model::waits::WaitSample;
use culprit_mssql_knowledge::activity::WaitScope;
use culprit_mssql_knowledge::resources::scan_pressure::sample::SampleReading;
use std::time::{Duration, Instant};

/// Two readings of wait totals and counters `seconds` apart; the difference is what happened in between.
pub(crate) async fn sample<R: NativeRead>(
    reader: &mut R,
    scope: WaitScope,
    seconds: u32,
) -> culprit_model::Result<WaitSample> {
    let started = Instant::now();
    let taken_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let first = SampleReading::read(reader, scope).await?;
    tokio::time::sleep(Duration::from_secs(u64::from(seconds))).await;
    let second = SampleReading::read(reader, scope).await?;
    first.finish(second, taken_at, seconds, started.elapsed().as_secs_f64().max(1.0))
}

#[cfg(test)]
use crate::probe::Probe;
#[cfg(test)]
use culprit_mssql_knowledge::resources::scan_pressure::history::{HistoryRead, project_history};
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::resources::scan_pressure::signals::{
    oldest_transaction_signal, pending_grants_signal, resource_signals, threadpool_now_signal, version_store_signal,
};
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::resources::scan_pressure::{
    sample::{sample_method, sample_notes},
    signals::{counter_signals, sampled_signals, wait_total_signals},
};
#[cfg(test)]
use culprit_mssql_knowledge::scan::areas::pressure::history_from;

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
    #[test]
    fn only_a_readable_scope_can_start_a_wait_sample() {
        use culprit_mssql_knowledge::resources::scan_pressure::sample::admit;
        for (edition, scope) in [(3, WaitScope::Server), (5, WaitScope::Database)] {
            let mut probe = crate::probe::tests::probe(edition, false);
            let (observed, budget) = admit(&probe, 60).unwrap();
            assert!(observed == scope);
            assert_eq!(budget.total_timeout_ms, 120_000);
            assert_eq!(admit(&probe, u32::MAX).unwrap().1.total_timeout_ms, 900_000);
            probe.can_view_database_state = None;
            let denial = admit(&probe, 60).err().unwrap();
            assert_eq!(denial.code, culprit_model::ErrorCode::PermissionDenied);
            assert_eq!(denial.hint, Some(probe.grant_hint()));
        }
    }

    #[tokio::test]
    async fn a_failed_counter_read_stops_sampling_without_waiting_or_sending_more_queries() {
        use crate::{read::ReadError, resources::test_support::FakeRead};
        use culprit_protocol::CollectionStop;
        for reason in [CollectionStop::TimedOut, CollectionStop::Cancelled, CollectionStop::CancellationUnconfirmed] {
            let mut reader = FakeRead::new(vec![
                Ok(vec![culprit_mssql_knowledge::activity::reads::waits::fixture::row("WRITELOG", 10)]),
                Err(ReadError::Stopped(reason)),
            ]);
            let result = tokio::time::timeout(Duration::from_millis(50), sample(&mut reader, WaitScope::Database, 60))
                .await
                .unwrap();
            assert_eq!(CollectionStop::from_error(&result.err().unwrap()), reason);
            assert_eq!(reader.calls.len(), 2);
        }
    }
    #[tokio::test]
    async fn a_failed_second_counter_read_cannot_publish_a_complete_wait_sample() {
        use crate::{read::ReadError, resources::test_support::FakeRead};
        use culprit_protocol::CollectionStop;
        let mut reader = FakeRead::new(vec![
            Ok(vec![culprit_mssql_knowledge::activity::reads::waits::fixture::row("WRITELOG", 10)]),
            Ok(vec![crate::performance::tests::row()]),
            Ok(vec![culprit_mssql_knowledge::activity::reads::waits::fixture::row("WRITELOG", 20)]),
            Err(ReadError::Stopped(CollectionStop::TimedOut)),
        ]);
        let error = sample(&mut reader, WaitScope::Database, 0).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
        assert_eq!(reader.calls.len(), 4);
    }
}
