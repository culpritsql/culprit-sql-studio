use super::*;
use crate::reads::session::Value;
use crate::{reads::session::Rec, reads::testing::Read};
use culprit_model::{DatabaseIdentity, ErrorCode, MeasurementScope, ResetMarker, SourceState};

fn target() -> CollectionTarget {
    DatabaseIdentity::server(crate::ID, "app", "fixture.invalid", 3306, None).into()
}

fn row(name: &str, value: Value) -> Rec {
    Rec::from_values(vec![("variable_name", Value::from(name)), ("value", value)])
}

async fn base() -> SnapshotBaseFields {
    use crate::reads::acquire::collect::scan_fixture::acquire_scan_fixture;
    use culprit_model::snapshot_options::SnapshotOptions;
    let (base, _, _) =
        acquire_scan_fixture(&SnapshotOptions { plans: 0, ..Default::default() }, SourceShutdown::Quiescent, true)
            .await
            .unwrap()
            .into_parts();
    base.into_fields()
}

#[test]
fn native_points_remain_provisional_and_keep_exact_server_scope_without_probe_ages_or_grades() {
    crate::reads::testing::complete(async {
        let mut reader = Read::with(vec![Ok(vec![
            row("Connections", Value::from("18446744073709551615")),
            row("Aborted_clients", Value::UInt(0)),
            row("Connection_errors_select", Value::UInt(9_007_199_254_740_993)),
        ])]);
        let reading = read(&mut reader, target()).await.unwrap();
        assert_eq!(reader.recorded_count(), 1);
        assert_eq!(reader.closed, 0);
        assert!(reading.point.is_valid());
        assert!(reading.point.context.native().is_none(), "client acquisition bounds supply no native member or clock");
        for point in &reading.point.counters {
            assert_eq!(point.scope, MeasurementScope::Server);
            assert!(point.counters.iter().all(|counter| counter.reset == ResetMarker::Unknown));
        }
        let expected = reading.point.counters.clone();
        let (point, coverage) = settle(Ok(reading), reader.finish());
        assert_eq!(reader.closed, 1);
        let point = point.unwrap();
        assert!(point.is_valid());
        assert_eq!(point.counters, expected);
        assert_eq!(point.counters[0].counters[0].value.integer(), Some(u64::MAX));
        assert_eq!(point.counters[1].counters[0].value.integer(), Some(0));
        assert_eq!(point.counters[2].counters[0].value.integer(), Some(9_007_199_254_740_993));
        assert_eq!(point.source.state, SourceState::Partial);
        assert_eq!(coverage.outcomes()[0].state, SourceState::Collected);
    });
}

#[test]
fn native_denial_unsupported_timeout_and_cancel_preserve_original_source_failure_without_fallback() {
    crate::reads::testing::complete(async {
        for error in [
            Error::new(ErrorCode::PermissionDenied, "native denied"),
            Error::new(ErrorCode::Unsupported, "native unsupported"),
            CollectionStop::TimedOut.error(),
            CollectionStop::Cancelled.error(),
            CollectionStop::QueryLimit.error(),
        ] {
            let expected_code = error.code;
            let expected_stop = match error.detail {
                Some(culprit_model::ErrorDetail::CollectionStopped(stop)) => Some(stop),
                _ => None,
            };
            let mut reader = Read::with(vec![Err(error)]);
            let reading = read(&mut reader, target()).await.unwrap();
            assert_eq!(reader.recorded_count(), 1);
            assert!(reading.point.counters.is_empty());
            assert_eq!(reading.point.source.state, SourceState::Unavailable);
            assert_eq!(reading.point.source.error_code, Some(expected_code));
            assert_eq!(reading.point.source.stopped, expected_stop);
            let (point, coverage) = settle(Ok(reading), reader.finish());
            assert!(point.unwrap().counters.is_empty());
            assert_eq!(coverage.outcomes()[0].state, SourceState::Unavailable);
            assert_eq!(reader.closed, 1);
            assert!(reader.replies.is_empty());
        }
    });
}

#[test]
fn unconfirmed_shared_reader_discards_provisional_native_points_and_cannot_claim_an_empty_success() {
    crate::reads::testing::complete(async {
        let mut reader = Read::with(vec![Ok(vec![row("Aborted_connects", Value::UInt(9))])]);
        reader.shutdown = Some(SourceShutdown::Unconfirmed);
        let reading = read(&mut reader, target()).await.unwrap();
        let mut base = base().await;
        let (point, coverage) = settle(Ok(reading), reader.finish());
        replace_coverage(&mut base, coverage, &Default::default());
        let native = point.unwrap();
        assert!(native.is_valid());
        assert!(native.counters.is_empty());
        assert_eq!(native.source.state, SourceState::Unavailable);
        assert_eq!(native.source.stopped, Some(CollectionStop::CancellationUnconfirmed));
        assert!(
            base.sources
                .iter()
                .any(|source| source.source == sources::CONNECTIONS.name && source.state == SourceState::Unavailable)
        );
        assert_eq!(reader.closed, 1);
    });
}

#[test]
fn absent_variables_remain_a_partial_unknown_roster_and_terminal_zero_budget_starts_no_native_work() {
    crate::reads::testing::complete(async {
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
    });
}

#[test]
fn a_failed_replacement_cannot_retain_earlier_positive_outcomes() {
    crate::reads::testing::complete(async {
        let mut base = base().await;
        let mut reader = Read::with(vec![Ok(vec![row("Connections", Value::UInt(5))])]);
        let reading = read(&mut reader, target()).await;
        let (point, coverage) = settle(reading, reader.finish());
        replace_coverage(&mut base, coverage, &Default::default());
        assert_eq!(point.unwrap().counters[0].counters[0].value.integer(), Some(5));
        let outcome = |fields: &SnapshotBaseFields| {
            fields.sources.iter().find(|source| source.source == sources::CONNECTIONS.name).unwrap().clone()
        };

        let mut reader = Read::with(vec![Err(Error::new(ErrorCode::PermissionDenied, "native denied"))]);
        let reading = read(&mut reader, target()).await;
        let (point, coverage) = settle(reading, reader.finish());
        replace_coverage(&mut base, coverage, &Default::default());
        let current = point.unwrap();
        assert!(current.is_valid());
        assert!(current.counters.is_empty());
        assert_eq!(current.source.state, SourceState::Unavailable);
        assert_eq!(current.source.records, 0);
        assert_eq!(current.source.error_code, Some(ErrorCode::PermissionDenied));
        assert_eq!(outcome(&base).state, SourceState::Unavailable);
        let is_closed = |fields: &SnapshotBaseFields| {
            fields.closed.iter().flat_map(|closed| &closed.sources).any(|one| one.source == sources::CONNECTIONS.name)
        };
        assert!(is_closed(&base), "the right that it lacks is said once for all sources");
        let recorded_notes = base.notes.len();

        let (point, coverage) = settle(Err(CollectionStop::InvalidPage.error()), SourceShutdown::Quiescent);
        replace_coverage(&mut base, coverage, &Default::default());
        assert!(point.is_none());
        assert_eq!(outcome(&base).state, SourceState::Unavailable);
        assert!(!is_closed(&base), "this time it was the answer");
        assert!(base.notes.len() > recorded_notes, "previous failure notes remain separate from current coverage");

        let recorded_notes = serde_json::to_value(&base.notes).unwrap();
        let mut reader = Read::with(vec![Ok(vec![row("Connections", Value::UInt(0))])]);
        let reading = read(&mut reader, target()).await;
        let (point, coverage) = settle(reading, reader.finish());
        replace_coverage(&mut base, coverage, &Default::default());
        let current = point.unwrap();
        assert!(current.is_valid());
        assert_eq!(current.source.records, 1);
        assert_eq!(current.source.error_code, None);
        assert_eq!(current.counters[0].counters[0].value.integer(), Some(0));
        let outcome = outcome(&base);
        assert_eq!(outcome.state, SourceState::Collected);
        assert!(outcome.reason.is_none());
        assert_eq!(serde_json::to_value(&base.notes).unwrap(), recorded_notes);
    });
}
