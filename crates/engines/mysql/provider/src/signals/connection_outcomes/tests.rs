use super::*;
use crate::{
    read::{OwnedRead, test_support::Read},
    rows::Rec,
};
use culprit_core::{
    ConnectionOutcomeMetricKind, DatabaseIdentity, ErrorCode, MeasurementScope, ResetMarker, SourceState,
};
use mysql_async::Value;

fn target() -> CollectionTarget {
    DatabaseIdentity::server(culprit_core::engine_ids::MYSQL, "app", "fixture.invalid", 3306, None).into()
}

fn row(name: &str, value: Value) -> Rec {
    Rec::from_values(vec![("variable_name", Value::from(name)), ("value", value)])
}

fn base() -> SnapshotBaseFields {
    let mut snapshot: culprit_core::SnapshotDraft = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../../fixtures/mysql-demo.json"
    )))
    .unwrap();
    snapshot.server.database = "app".into();
    snapshot.bind_identity(target().database().unwrap().clone());
    snapshot.workload = None;
    snapshot.observations.clear();
    snapshot.pressure = Some(Default::default());
    snapshot.sources.clear();
    snapshot.checked_pair().unwrap().base().clone().into_fields()
}

fn compose(base: &SnapshotBaseFields, point: Option<ConnectionStatusRead>) -> culprit_core::SnapshotDraft {
    use culprit_core::{MysqlScanBindings, SnapshotAcquisition, SnapshotOptions, telemetry::StatementCounterSnapshot};
    use culprit_model::SnapshotBase;
    use culprit_mysql_knowledge::scan::{MysqlAcquisition, ScanOriginals};
    let base = SnapshotBase::assemble(base.clone(), Coverage::default()).unwrap();
    let input = MysqlAcquisition::new(base, ScanOriginals { connections: point, ..Default::default() }).unwrap();
    let bindings = MysqlScanBindings {
        workload: None,
        waits: vec![],
        statement_work: Box::new(StatementCounterSnapshot::unavailable(
            crate::native::statements::SOURCE,
            ErrorCode::Unsupported,
            None,
        )),
        shutdown: SourceShutdown::Quiescent,
    };
    SnapshotAcquisition::from_mysql(input, bindings, &SnapshotOptions::default())
        .unwrap()
        .compose(crate::native_owner(), &culprit_portable_roster::builtin_roster())
        .unwrap()
}

#[tokio::test]
async fn native_points_remain_provisional_and_keep_exact_server_scope_without_probe_ages_or_grades() {
    let mut reader = Read::with(vec![Ok(vec![
        row("Connections", Value::from("18446744073709551615")),
        row("Aborted_clients", Value::UInt(0)),
        row("Connection_errors_select", Value::UInt(9_007_199_254_740_993)),
    ])]);
    let reading = read(&mut reader, target()).await.unwrap();
    assert_eq!(reader.query_count(), 1);
    assert_eq!(reader.closed, 0);
    assert!(reading.point.is_valid());
    assert!(reading.point.context.native().is_none(), "client acquisition bounds supply no native member or clock");
    for point in &reading.point.counters {
        assert_eq!(point.scope, MeasurementScope::Server);
        assert!(point.counters.iter().all(|counter| counter.reset == ResetMarker::Unknown));
    }
    let expected = reading.point.counters.clone();
    let mut base = base();
    let shutdown = reader.close().await;
    let (point, coverage) = settle(Ok(reading), shutdown);
    replace_coverage(&mut base, coverage);
    let snapshot = compose(&base, point);
    assert_eq!(reader.closed, 1);
    let actual = snapshot.pressure.as_ref().unwrap().native.connection_outcomes.as_ref().unwrap();
    assert_eq!(
        actual.observations.iter().map(|value| &value.counters).collect::<Vec<_>>(),
        expected.iter().collect::<Vec<_>>()
    );
    for kind in [
        ConnectionOutcomeMetricKind::ConnectionAttempts,
        ConnectionOutcomeMetricKind::AbortedClientConnections,
        ConnectionOutcomeMetricKind::ConnectionErrorsSelect,
    ] {
        assert!(actual.rate(kind).is_none());
    }
    assert_eq!(actual.observations[0].counters.counters[0].value.integer(), Some(u64::MAX));
    assert_eq!(actual.observations[1].counters.counters[0].value.integer(), Some(0));
    assert_eq!(actual.observations[2].counters.counters[0].value.integer(), Some(9_007_199_254_740_993));
    assert_eq!(actual.sources[0].state, SourceState::Partial);
    assert!(snapshot.pressure.as_ref().unwrap().signals.is_empty(), "native attempts are not inferred rates or grades");
}

#[tokio::test]
async fn native_denial_unsupported_timeout_and_cancel_preserve_original_source_failure_without_fallback() {
    for error in [
        Error::new(ErrorCode::PermissionDenied, "native denied"),
        Error::new(ErrorCode::Unsupported, "native unsupported"),
        CollectionStop::TimedOut.error(),
        CollectionStop::Cancelled.error(),
        CollectionStop::QueryLimit.error(),
    ] {
        let expected_code = error.code;
        let expected_stop = match error.detail {
            Some(culprit_core::ErrorDetail::CollectionStopped(stop)) => Some(stop),
            _ => None,
        };
        let mut reader = Read::with(vec![Err(error)]);
        let reading = read(&mut reader, target()).await.unwrap();
        assert_eq!(reader.query_count(), 1);
        assert!(reading.point.counters.is_empty());
        assert_eq!(reading.point.source.state, SourceState::Unavailable);
        assert_eq!(reading.point.source.error_code, Some(expected_code));
        assert_eq!(reading.point.source.stopped, expected_stop);
        let (point, coverage) = settle(Ok(reading), reader.close().await);
        assert!(point.unwrap().counters.is_empty());
        assert_eq!(coverage.outcomes()[0].state, SourceState::Unavailable);
        assert_eq!(reader.closed, 1);
        assert!(reader.replies.is_empty());
    }
}

#[tokio::test]
async fn unconfirmed_shared_reader_discards_provisional_native_points_and_cannot_claim_an_empty_success() {
    let mut reader = Read::with(vec![Ok(vec![row("Aborted_connects", Value::UInt(9))])]);
    reader.shutdown = Some(SourceShutdown::Unconfirmed);
    let reading = read(&mut reader, target()).await.unwrap();
    let mut base = base();
    let (point, coverage) = settle(Ok(reading), reader.close().await);
    replace_coverage(&mut base, coverage);
    let snapshot = compose(&base, point);
    let native = snapshot.pressure.as_ref().unwrap().native.connection_outcomes.as_ref().unwrap();
    assert!(native.is_valid());
    assert!(native.observations.is_empty());
    assert_eq!(native.sources[0].state, SourceState::Unavailable);
    assert_eq!(native.sources[0].stopped, Some(CollectionStop::CancellationUnconfirmed));
    assert!(
        snapshot
            .sources
            .iter()
            .any(|source| source.source == sources::CONNECTIONS.name && source.state == SourceState::Unavailable)
    );
    assert_eq!(reader.closed, 1);
}

#[tokio::test]
async fn absent_variables_remain_a_partial_unknown_roster_and_terminal_zero_budget_starts_no_native_work() {
    let mut reader = Read::with(vec![Ok(vec![])]);
    let reading = read(&mut reader, target()).await.unwrap();
    assert!(reading.point.counters.is_empty());
    assert_eq!(reading.point.source.state, SourceState::Partial);
    assert_eq!(reading.point.source.records, 0);
    assert!(!reading.point.source.complete_scope);
    let mut reader = Read::with(vec![]).with_query_budget(0, 0);
    let reading = read(&mut reader, target()).await.unwrap();
    assert!(reader.queries.is_empty());
    assert_eq!(reading.point.source.stopped, Some(CollectionStop::QueryLimit));
    assert_eq!(reading.point.source.state, SourceState::Unavailable);
}

#[tokio::test]
async fn a_failed_replacement_cannot_retain_earlier_positive_outcomes() {
    let mut base = base();
    let mut reader = Read::with(vec![Ok(vec![row("Connections", Value::UInt(5))])]);
    let reading = read(&mut reader, target()).await;
    let (point, coverage) = settle(reading, reader.close().await);
    replace_coverage(&mut base, coverage);
    let snapshot = compose(&base, point);
    assert!(!snapshot.pressure.as_ref().unwrap().native.connection_outcomes.as_ref().unwrap().observations.is_empty());

    let mut reader = Read::with(vec![Err(Error::new(ErrorCode::PermissionDenied, "native denied"))]);
    let reading = read(&mut reader, target()).await;
    let (point, coverage) = settle(reading, reader.close().await);
    replace_coverage(&mut base, coverage);
    let snapshot = compose(&base, point);
    let current = snapshot.pressure.as_ref().unwrap().native.connection_outcomes.as_ref().unwrap();
    assert!(current.is_valid());
    assert!(current.observations.is_empty());
    assert_eq!(current.sources[0].state, SourceState::Unavailable);
    assert_eq!(current.sources[0].records, 0);
    assert_eq!(current.sources[0].error_code, Some(ErrorCode::PermissionDenied));
    assert_eq!(snapshot.source_outcome(sources::CONNECTIONS.name).unwrap().state, SourceState::Unavailable);
    let recorded_notes = snapshot.notes.len();
    assert!(recorded_notes > 0);

    let (point, coverage) = settle(Err(CollectionStop::InvalidPage.error()), SourceShutdown::Quiescent);
    replace_coverage(&mut base, coverage);
    let snapshot = compose(&base, point);
    assert!(snapshot.pressure.as_ref().unwrap().native.connection_outcomes.is_none());
    assert_eq!(snapshot.source_outcome(sources::CONNECTIONS.name).unwrap().state, SourceState::Unavailable);
    assert!(snapshot.notes.len() > recorded_notes, "previous failure notes remain separate from current coverage");

    let recorded_notes = serde_json::to_value(&snapshot.notes).unwrap();
    let mut reader = Read::with(vec![Ok(vec![row("Connections", Value::UInt(0))])]);
    let reading = read(&mut reader, target()).await;
    let (point, coverage) = settle(reading, reader.close().await);
    replace_coverage(&mut base, coverage);
    let snapshot = compose(&base, point);
    let current = snapshot.pressure.as_ref().unwrap().native.connection_outcomes.as_ref().unwrap();
    assert!(current.is_valid());
    assert_eq!(current.sources[0].records, 1);
    assert_eq!(current.sources[0].error_code, None);
    assert_eq!(current.observations[0].counters.counters[0].value.integer(), Some(0));
    let outcome = snapshot.source_outcome(sources::CONNECTIONS.name).unwrap();
    assert_eq!(outcome.state, SourceState::Collected);
    assert!(outcome.reason.is_none());
    assert_eq!(serde_json::to_value(&snapshot.notes).unwrap(), recorded_notes);
}
