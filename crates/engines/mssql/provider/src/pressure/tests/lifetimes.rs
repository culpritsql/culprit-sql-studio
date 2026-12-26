use super::*;
use crate::resources::test_support::FakeRead;
use crate::resources::test_support::refusal;
use culprit_model::resources::signal_id;
use culprit_model::{ErrorCode, MeasurementScope, ResetMarker};
use culprit_mssql_knowledge::catalog::reads::server_start;
use culprit_mssql_knowledge::scan::signals::fixture::native_counters;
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
        started_at: Ok(started_at.map(str::to_string)),
        query_store: crate::probe::QueryStoreProbe::Failed(crate::read::invalid_data()),
    }
}

const STARTED: &str = "2026-10-01T06:00:00Z";

fn reader(prefix: &str) -> FakeRead {
    FakeRead::new(vec![
        Ok(vec![
            culprit_mssql_knowledge::activity::reads::waits::fixture::row("THREADPOOL", 10_000),
            culprit_mssql_knowledge::activity::reads::waits::fixture::row("RESOURCE_SEMAPHORE", 20_000),
        ]),
        Ok(native_counters(prefix)),
        Ok(vec![server_start::fixture::row(STARTED, 200.0)]),
    ])
}

#[tokio::test]
async fn an_earlier_pooled_probe_cannot_supply_the_lifetime_of_the_current_native_counter_read() {
    for prefix in ["MSSQL$other-member", "SQLServer"] {
        for started_at in [Some("2000-01-01T00:00:00Z"), Some("2026-11-15T00:00:00Z"), Some("invalid"), None] {
            let mut io = reader(prefix);
            let history = history_from(&mut io, false, true).await;
            let captured = project_history(&probe(started_at), history);
            let totals = captured.pressure.base.signals.iter().filter(|signal| signal.scope == SignalScope::Cumulative);
            let starts = totals.map(|signal| signal.counted_from.as_ref().unwrap()).collect::<Vec<_>>();
            assert!(starts.len() > 5, "every total brings the start of the server that counted it");
            assert!(starts.iter().all(|start| start.at.as_str() == STARTED));
            let batches = culprit_model::MetricKey::from_static(signal_id::BATCH_REQUESTS);
            assert_eq!(captured.pressure.base.signal(&batches).unwrap().value, 10.0);
            let observations = &captured.pressure.wait_counters.as_ref().unwrap().observations;
            assert!(!observations.is_empty());
            assert!(observations.iter().all(|wait| wait.scope == MeasurementScope::Server));
            assert!(observations.iter().all(|wait| wait.reset == ResetMarker::Unknown));
            assert_eq!(captured.pressure.base.uptime_hours, None);
            assert!(captured.pressure.base.signals.iter().all(|signal| !matches!(
                signal.key.as_str(),
                signal_id::NEW_CONNECTIONS | signal_id::THREADPOOL_WAITS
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
            assert_eq!(io.calls.len(), 3);
            assert!(
                io.calls[2].sql.contains("sys.dm_os_sys_info"),
                "the connection of the counters says its own start"
            );
            assert_eq!(io.closed, 1);
        }
    }
}

#[tokio::test]
async fn unknown_wait_reset_never_becomes_a_startup_lifetime_even_with_a_matching_counter_label() {
    let mut io = reader("SQLServer");
    let history = history_from(&mut io, false, false).await;
    assert_eq!(io.calls.len(), 2, "a login that can't read the start isn't asked to try it again");
    let mut same_label = probe(Some("2000-01-01T00:00:00Z"));
    same_label.edition = "SQLServer".into();
    let captured = project_history(&same_label, history);
    assert_eq!(captured.pressure.base.uptime_hours, None);
    let worker =
        captured.pressure.base.signal(&culprit_model::MetricKey::from_static(signal_id::THREADPOOL_WAIT_MS)).unwrap();
    assert_eq!(worker.value, 10_000.0);
    assert_eq!(worker.status, SignalStatus::Info);
    assert_eq!(worker.scope, SignalScope::Cumulative);
    assert_eq!(worker.counted_from, None);
    assert!(
        captured.pressure.base.signal(&culprit_model::MetricKey::from_static(signal_id::THREADPOOL_WAITS)).is_none()
    );
}

#[tokio::test]
async fn unconfirmed_close_invalidates_both_histories_and_a_missing_counter_source_keeps_wait_positives() {
    let mut uncertain = reader("SQLServer");
    uncertain.shutdown = SourceShutdown::Unconfirmed;
    let history = history_from(&mut uncertain, false, true).await;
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
    let history = history_from(&mut partial, false, false).await;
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
