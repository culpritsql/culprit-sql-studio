use super::*;
use crate::resources::test_support::refusal;
use crate::{
    read::ReadError,
    resources::test_support::{FakeRead, replace},
    value::{Rec, Val},
};
use culprit_model::{Error, ErrorCode, MeasurementScope, ResetMarker, resources::signal_id};
use culprit_protocol::{CollectionStop, SourceShutdown};

pub(super) fn probe(started_at: Option<&str>) -> Probe {
    Probe {
        version: "16.0.1000.6".into(),
        capabilities: crate::probe::observed(3, Some(16), false),
        edition: "fixture".into(),
        database: "sample".into(),
        data_bytes: None,
        can_view_database_state: Some(true),
        can_view_server_state: Some(true),
        can_showplan: Some(true),
        can_view_definition: Some(true),
        login: "fixture".into(),
        user: "fixture".into(),
        started_at: started_at.map(str::to_string),
        query_store: crate::probe::QueryStoreProbe::Failed(crate::read::invalid_data()),
    }
}

pub(super) fn native_counters(prefix: &str) -> Vec<Rec> {
    [
        ("SQL Statistics", "Batch Requests/sec", 2000, 272_696_576),
        ("SQL Statistics", "SQL Compilations/sec", 600, 272_696_576),
        ("SQL Statistics", "SQL Re-Compilations/sec", 100, 272_696_576),
        ("Buffer Manager", "Page life expectancy", 400, 65_792),
        ("General Statistics", "Logins/sec", 1000, 272_696_576),
        ("General Statistics", "Connection Reset/sec", 9000, 272_696_576),
    ]
    .into_iter()
    .map(|(family, name, value, native_type)| {
        replace(
            &crate::performance::tests::row(),
            &[
                ("native_object", Val::Text(format!("{prefix}:{family}"))),
                ("native_name", Val::Text(name.into())),
                ("native_type", Val::Int(native_type)),
                ("value", Val::Int(value)),
            ],
        )
    })
    .collect()
}

fn reader(prefix: &str) -> FakeRead {
    FakeRead::new(vec![
        Ok(vec![
            culprit_mssql_knowledge::activity::reads::waits::fixture::row("THREADPOOL", 10_000),
            culprit_mssql_knowledge::activity::reads::waits::fixture::row("RESOURCE_SEMAPHORE", 20_000),
        ]),
        Ok(native_counters(prefix)),
    ])
}

#[tokio::test]
async fn history_terminal_stops_close_the_owner_without_dispatching_performance_counters() {
    let errors = [
        CollectionStop::TimedOut,
        CollectionStop::Cancelled,
        CollectionStop::CancellationUnconfirmed,
        CollectionStop::QueryLimit,
        CollectionStop::ByteLimit,
        CollectionStop::PageLimit,
        CollectionStop::Pressure,
        CollectionStop::PressureUnavailable,
        CollectionStop::SourceChanged,
    ]
    .map(CollectionStop::error)
    .into_iter()
    .chain([
        Error::new(ErrorCode::Timeout, "fixture timeout"),
        Error::new(ErrorCode::ConnectionFailed, "fixture connection failure"),
        Error::new(ErrorCode::AuthFailed, "fixture authentication failure"),
    ]);
    for error in errors {
        let mut io = FakeRead::new(vec![Err(ReadError::Source(error.clone())), Ok(native_counters("SQLServer"))]);
        let HistoryRead { waits, counters, .. } = history_from(&mut io, false).await;
        assert_eq!(io.calls.len(), 1, "terminal failure must not dispatch another source: {error:?}");
        assert_eq!(io.closed, 1, "the same owner must still settle its source work");
        for result in [waits.map(|_| ()), counters.map(|_| ())] {
            let stopped = result.unwrap_err();
            assert_eq!(stopped.code, error.code);
            assert_eq!(stopped.detail, error.detail);
        }
    }
}

#[tokio::test]
async fn history_terminal_stop_keeps_an_unconfirmed_close_stronger_than_the_original_error() {
    let mut io =
        FakeRead::new(vec![Err(ReadError::Stopped(CollectionStop::TimedOut)), Ok(native_counters("SQLServer"))]);
    io.shutdown = SourceShutdown::Unconfirmed;
    let HistoryRead { waits, counters, .. } = history_from(&mut io, false).await;
    assert_eq!(io.calls.len(), 1);
    assert_eq!(io.closed, 1);
    for result in [waits.map(|_| ()), counters.map(|_| ())] {
        assert_eq!(CollectionStop::from_error(&result.unwrap_err()), CollectionStop::CancellationUnconfirmed);
    }
}

#[tokio::test]
async fn history_independent_source_gaps_keep_performance_evidence_without_retrying_waits() {
    for error in [
        Error::new(ErrorCode::PermissionDenied, "fixture denied"),
        CollectionStop::SourceUnavailable.error(),
        CollectionStop::RowLimit.error(),
    ] {
        let mut io = FakeRead::new(vec![Err(ReadError::Source(error.clone())), Ok(native_counters("SQLServer"))]);
        let HistoryRead { waits, counters, .. } = history_from(&mut io, false).await;
        assert_eq!(io.calls.len(), 2);
        assert_eq!(io.closed, 1);
        assert!(io.calls[0].sql.contains("sys.dm_os_wait_stats"));
        assert!(io.calls[1].sql.contains("sys.dm_os_performance_counters"));
        let failed = waits.unwrap_err();
        assert_eq!(failed.code, error.code);
        assert_eq!(failed.detail, error.detail);
        let counters = counters.unwrap();
        assert_eq!(counters.native_rows, 6);
        assert_eq!(counters.sample.counters.len(), 6);
    }
}

#[tokio::test]
async fn an_earlier_pooled_probe_cannot_supply_the_lifetime_of_the_current_native_counter_read() {
    for prefix in ["MSSQL$other-member", "SQLServer"] {
        for started_at in [Some("2000-01-01T00:00:00Z"), Some("2026-11-15T00:00:00Z"), Some("invalid"), None] {
            let mut io = reader(prefix);
            let history = history_from(&mut io, false).await;
            let captured = project_history(&probe(started_at), history);
            let observations = &captured.pressure.wait_counters.as_ref().unwrap().observations;
            assert!(!observations.is_empty());
            assert!(observations.iter().all(|wait| wait.scope == MeasurementScope::Server));
            assert!(observations.iter().all(|wait| wait.reset == ResetMarker::Unknown));
            assert_eq!(captured.pressure.base.uptime_hours, None);
            assert!(captured.pressure.base.signals.iter().all(|signal| !matches!(
                signal.key.as_str(),
                signal_id::BATCH_REQUESTS | signal_id::NEW_CONNECTIONS | signal_id::THREADPOOL_WAITS
            )));
            let compiled = captured
                .pressure
                .base
                .signal(&culprit_model::MetricKey::from_static(signal_id::COMPILES_PER_BATCH))
                .unwrap();
            assert_eq!(compiled.value, 25.0);
            assert_eq!(compiled.status, SignalStatus::Info);
            assert_eq!(compiled.scope, SignalScope::Cumulative);
            assert!(captured.pressure.base.signals.iter().all(|signal| {
                signal.scope == SignalScope::Cumulative
                    || signal.key == signal_id::PAGE_LIFE && signal.scope == SignalScope::Now
            }));
            assert_eq!(
                captured
                    .pressure
                    .base
                    .signal(&culprit_model::MetricKey::from_static(signal_id::RECOMPILES_PER_BATCH))
                    .unwrap()
                    .value,
                5.0
            );
            assert_eq!(
                captured
                    .pressure
                    .base
                    .signal(&culprit_model::MetricKey::from_static(signal_id::POOLED_REUSE))
                    .unwrap()
                    .value,
                90.0
            );
            assert_eq!(
                captured
                    .pressure
                    .base
                    .signal(&culprit_model::MetricKey::from_static(signal_id::PAGE_LIFE))
                    .unwrap()
                    .value,
                400.0
            );
            assert_eq!(
                captured
                    .pressure
                    .base
                    .signal(&culprit_model::MetricKey::from_static(signal_id::THREADPOOL_WAIT_MS))
                    .unwrap()
                    .value,
                10_000.0
            );
            assert_eq!(
                captured
                    .pressure
                    .base
                    .signal(&culprit_model::MetricKey::from_static(signal_id::GRANT_WAIT_MS))
                    .unwrap()
                    .value,
                20_000.0
            );
            assert!(captured.waits.iter().any(|wait| wait.wait_ms.is_some_and(|ms| ms > 0.0)));
            assert_eq!(io.calls.len(), 2, "qualifying lifetime cannot introduce native metadata queries");
            assert_eq!(io.closed, 1);
        }
    }
}

#[tokio::test]
async fn unknown_wait_reset_never_becomes_a_startup_lifetime_even_with_a_matching_counter_label() {
    let mut io = reader("SQLServer");
    let history = history_from(&mut io, false).await;
    let mut same_label = probe(Some("2000-01-01T00:00:00Z"));
    same_label.edition = "SQLServer".into();
    let captured = project_history(&same_label, history);
    assert_eq!(captured.pressure.base.uptime_hours, None);
    let worker =
        captured.pressure.base.signal(&culprit_model::MetricKey::from_static(signal_id::THREADPOOL_WAIT_MS)).unwrap();
    assert_eq!(worker.value, 10_000.0);
    assert_eq!(worker.status, SignalStatus::Info);
    assert_eq!(worker.scope, SignalScope::Cumulative);
    assert!(
        captured.pressure.base.signal(&culprit_model::MetricKey::from_static(signal_id::THREADPOOL_WAITS)).is_none()
    );
}

#[tokio::test]
async fn unconfirmed_close_invalidates_both_histories_and_a_missing_counter_source_keeps_wait_positives() {
    let mut uncertain = reader("SQLServer");
    uncertain.shutdown = SourceShutdown::Unconfirmed;
    let history = history_from(&mut uncertain, false).await;
    assert_eq!(
        CollectionStop::from_error(history.waits.as_ref().err().unwrap()),
        CollectionStop::CancellationUnconfirmed
    );
    assert_eq!(
        CollectionStop::from_error(history.counters.as_ref().err().unwrap()),
        CollectionStop::CancellationUnconfirmed
    );
    let captured = project_history(&probe(None), history);
    assert!(captured.pressure.base.signals.is_empty());
    assert!(captured.waits.is_empty());
    assert_eq!(uncertain.closed, 1);

    let mut partial = FakeRead::new(vec![
        Ok(vec![culprit_mssql_knowledge::activity::reads::waits::fixture::row("THREADPOOL", 1000)]),
        Err(refusal(ErrorCode::PermissionDenied, 300)),
    ]);
    let history = history_from(&mut partial, false).await;
    let captured = project_history(&probe(Some("2000-01-01T00:00:00Z")), history);
    assert_eq!(captured.pressure.base.uptime_hours, None);
    assert_eq!(
        captured
            .pressure
            .base
            .signal(&culprit_model::MetricKey::from_static(signal_id::THREADPOOL_WAIT_MS))
            .unwrap()
            .value,
        1000.0
    );
    assert!(
        captured.pressure.base.signal(&culprit_model::MetricKey::from_static(signal_id::COMPILES_PER_BATCH)).is_none()
    );
    assert_eq!(partial.calls.len(), 2);
    assert_eq!(partial.closed, 1);
}
