use crate::catalog::reads::server_start;
use crate::resources::scan_pressure::history::HistoryRead;
use crate::scan::areas::pressure::history_from;
use crate::scan::signals::fixture::native_counters;
use crate::session::ReadError;
use crate::session::scripted::FakeRead;
use culprit_model::{Error, ErrorCode};
use culprit_protocol::{CollectionStop, SourceShutdown};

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
        let HistoryRead { waits, counters, .. } = history_from(&mut io, false, true).await;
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
    let HistoryRead { waits, counters, .. } = history_from(&mut io, false, true).await;
    assert_eq!(io.calls.len(), 1);
    assert_eq!(io.closed, 1);
    for result in [waits.map(|_| ()), counters.map(|_| ())] {
        assert_eq!(CollectionStop::from_error(&result.unwrap_err()), CollectionStop::CancellationUnconfirmed);
    }
}

#[tokio::test]
async fn history_independent_source_gaps_keep_dated_performance_evidence_without_retrying_waits() {
    for error in [
        Error::new(ErrorCode::PermissionDenied, "fixture denied"),
        CollectionStop::SourceUnavailable.error(),
        CollectionStop::RowLimit.error(),
    ] {
        let mut io = FakeRead::new(vec![
            Err(ReadError::Source(error.clone())),
            Ok(native_counters("SQLServer")),
            Ok(vec![server_start::fixture::row("2020-01-01T06:00:00Z", 7_200.0)]),
        ]);
        let HistoryRead { waits, counters, started, .. } = history_from(&mut io, false, true).await;
        assert_eq!(io.calls.len(), 3);
        assert_eq!(io.closed, 1);
        assert!(io.calls[0].sql.contains("sys.dm_os_wait_stats"));
        assert!(io.calls[1].sql.contains("sys.dm_os_performance_counters"));
        assert!(io.calls[2].sql.contains("sys.dm_os_sys_info"));
        assert_eq!(started.unwrap().unwrap().from.at.as_str(), "2020-01-01T06:00:00Z");
        let failed = waits.unwrap_err();
        assert_eq!(failed.code, error.code);
        assert_eq!(failed.detail, error.detail);
        let counters = counters.unwrap();
        assert_eq!(counters.native_rows, 6);
        assert_eq!(counters.sample.counters.len(), 6);
    }
}
