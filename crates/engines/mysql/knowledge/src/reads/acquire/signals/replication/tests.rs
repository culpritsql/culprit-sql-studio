use super::*;
use crate::reads::session::Value;
use crate::{reads::session::Rec, reads::testing::Read};
use culprit_model::{ErrorCode, SourceState, native_counters::MeasurementValue};

fn row(channel: &str) -> Rec {
    Rec::from_values(vec![
        ("Channel_Name", channel.into()),
        ("Source_Host", "source.example.invalid".into()),
        ("Replica_IO_Running", "Yes".into()),
        ("Replica_SQL_Running", "Yes".into()),
        ("Seconds_Behind_Source", Value::UInt(3_630)),
        ("SQL_Delay", Value::UInt(3_600)),
        ("Last_IO_Errno", Value::UInt(1045)),
        ("Last_SQL_Errno", Value::UInt(0)),
        ("Read_Source_Log_Pos", Value::UInt(9_007_199_254_740_993)),
    ])
}

/// A refusal names the right instead of the server's own words.
fn said_of(error: &Error) -> String {
    if error.is_about_a_right() { sources::REPLICATION.closed_message(&[]).render() } else { error.message.clone() }
}

#[test]
fn one_show_response_supplies_raw_channels_and_the_same_legacy_projection_without_owning_close() {
    crate::reads::testing::complete(async {
        let mut reader = Read::with(vec![Ok(vec![row("orders"), row("group_replication_recovery")])]);
        let reading = read(&mut reader, Flavor::Mysql, "8.4.11").await.unwrap();
        assert!(reading.error.is_none());
        assert!(reading.point.source.is_valid());
        assert!(matches!(reading.point.context, ObservationReadContext::Collector { .. }));
        assert!(reading.point.context.native().is_none());
        assert_eq!(reading.point.source.records, 2);
        assert_eq!(reader.queries.len(), 1);
        assert_eq!(reader.closed, 0);
        let shutdown = reader.finish();
        let (point, coverage) = settle(Ok(reading), shutdown);
        let point = point.unwrap();
        let replicas = point.replicas();
        assert_eq!(replicas.len(), 1, "group channels stay raw facts, not an asynchronous verdict");
        assert_eq!(replicas[0].lag_seconds, Some(30.0));
        assert_eq!(replicas[0].delay_seconds, Some(3_600.0));
        assert_eq!(replicas[0].condition, culprit_model::resources::ReplicaCondition::Replicating);
        assert_eq!(point.channels.len(), 2);
        let native = &point.channels[0];
        let received = native.counters.iter().find(|counter| counter.key == "received-source-log-position").unwrap();
        assert_eq!(received.value, MeasurementValue::count(9_007_199_254_740_993));
        assert_eq!(
            native.counters.iter().find(|counter| counter.key == "lag-seconds").unwrap().value.integer(),
            Some(3_630)
        );
        assert_eq!(
            native.counters.iter().find(|counter| counter.key == "io-error-code").unwrap().value.integer(),
            Some(1045)
        );
        assert!(native.is_valid());
        assert_eq!(coverage.outcomes()[0].state, SourceState::Collected);
        assert_eq!(reader.closed, 1);
    });
}

#[test]
fn native_empty_and_unavailable_are_distinct_completed_reads_without_retry_or_fallback() {
    crate::reads::testing::complete(async {
        let mut reader = Read::with(vec![Ok(vec![])]);
        let empty = read(&mut reader, Flavor::Mysql, "8.4.11").await.unwrap();
        assert!(empty.error.is_none());
        assert_eq!(empty.point.source.state, SourceState::Empty);
        assert!(empty.point.source.complete_scope);
        assert!(empty.point.source.is_valid());
        let shutdown = reader.finish();
        let (_, coverage) = settle(Ok(empty), shutdown);
        assert_eq!(coverage.outcomes()[0].state, SourceState::Empty);
        assert_eq!(reader.closed, 1);
        let errors = [
            Error::new(ErrorCode::PermissionDenied, "native permission denied"),
            CollectionStop::TimedOut.error(),
            CollectionStop::Cancelled.error(),
            CollectionStop::CancellationUnconfirmed.error(),
            CollectionStop::RowLimit.error(),
        ];
        for error in errors {
            let mut reader = Read::with(vec![Err(error.clone())]);
            let unavailable = read(&mut reader, Flavor::Mysql, "8.4.11").await.unwrap();
            assert_eq!(unavailable.error.as_ref().unwrap().detail, error.detail);
            assert_eq!(unavailable.point.source.state, SourceState::Unavailable);
            assert_eq!(unavailable.point.source.error_code, Some(error.code));
            assert!(!unavailable.point.source.complete_scope);
            assert!(unavailable.point.channels.is_empty());
            assert!(unavailable.point.source.is_valid());
            assert_eq!(reader.queries.len(), 1);
            assert_eq!(reader.closed, 0);
            let shutdown = reader.finish();
            let (point, coverage) = settle(Ok(unavailable), shutdown);
            let outcomes = coverage.outcomes();
            assert_eq!(outcomes[0].state, SourceState::Unavailable);
            let reason = outcomes[0].reason_text().unwrap();
            assert!(reason.contains(&said_of(&error)), "{reason}");
            assert!(point.unwrap().replicas().is_empty());
            assert_eq!(reader.closed, 1);
        }
    });
}

#[test]
fn malformed_native_channel_never_becomes_healthy_empty_or_a_legacy_first_row() {
    crate::reads::testing::complete(async {
        let malformed = row("orders").with_fields(&[("read_source_log_pos", "18446744073709551616".into())]);
        let mut reader = Read::with(vec![Ok(vec![row("a"), malformed])]);
        let unavailable = read(&mut reader, Flavor::Mysql, "8.4.11").await.unwrap();
        assert_eq!(unavailable.point.source.state, SourceState::Unavailable);
        assert_eq!(unavailable.point.source.stopped, Some(CollectionStop::InvalidPage));
        assert!(unavailable.point.channels.is_empty());
        let shutdown = reader.finish();
        let (point, coverage) = settle(Ok(unavailable), shutdown);
        assert!(point.unwrap().replicas().is_empty());
        assert_eq!(coverage.outcomes()[0].state, SourceState::Unavailable);
        assert_eq!(reader.queries.len(), 1);
    });
}

#[test]
fn unconfirmed_outer_shutdown_withholds_both_positive_and_empty_replication_publication() {
    crate::reads::testing::complete(async {
        for rows in [vec![row("orders")], vec![]] {
            let mut reader = Read::with(vec![Ok(rows)]);
            reader.shutdown = Some(SourceShutdown::Unconfirmed);
            let reading = read(&mut reader, Flavor::Mysql, "8.4.11").await.unwrap();
            let shutdown = reader.finish();
            let (point, coverage) = settle(Ok(reading), shutdown);
            let point = point.unwrap();
            assert!(point.replicas().is_empty() && point.channels.is_empty());
            assert_eq!(point.source.records, 0);
            assert_eq!(point.source.state, SourceState::Unavailable);
            assert_eq!(point.source.stopped, Some(CollectionStop::CancellationUnconfirmed));
            assert!(!point.source.complete_scope);
            assert!(point.source.is_valid());
            assert_eq!(coverage.outcomes()[0].state, SourceState::Unavailable);
            assert_eq!(reader.queries.len(), 1);
            assert_eq!(reader.closed, 1);
        }
    });
}

#[test]
fn a_native_failure_and_unconfirmed_shutdown_both_survive_without_a_successful_source_part() {
    crate::reads::testing::complete(async {
        for error in [
            Error::new(ErrorCode::PermissionDenied, "native replication permission denied"),
            CollectionStop::TimedOut.error(),
            CollectionStop::Cancelled.error(),
        ] {
            let mut reader = Read::with(vec![Err(error.clone())]);
            reader.shutdown = Some(SourceShutdown::Unconfirmed);
            let reading = read(&mut reader, Flavor::Mysql, "8.4.11").await.unwrap();
            assert_eq!(reading.error.as_ref().unwrap().detail, error.detail);
            let shutdown = reader.finish();
            let (point, coverage) = settle(Ok(reading), shutdown);
            let outcomes = coverage.outcomes();
            assert_eq!(outcomes[0].state, SourceState::Unavailable);
            let reason = outcomes[0].reason_text().unwrap();
            assert!(reason.contains(&said_of(&error)), "{reason}");
            assert!(reason.contains(&CollectionStop::CancellationUnconfirmed.error().message), "{reason}");
            let point = point.unwrap();
            assert!(point.source.is_valid() && point.channels.is_empty() && point.replicas().is_empty());
            assert_eq!(point.source.state, SourceState::Unavailable);
            assert_eq!(point.source.error_code, Some(error.code));
            assert_eq!(reader.queries.len(), 1);
            assert_eq!(reader.closed, 1);
            assert!(reader.replies.is_empty());
        }
    });
}

#[test]
fn raw_group_channels_are_collected_even_when_the_legacy_projection_has_no_rows() {
    crate::reads::testing::complete(async {
        let mut reader = Read::with(vec![Ok(vec![row("group_replication_recovery")])]);
        let reading = read(&mut reader, Flavor::Mysql, "8.4.11").await.unwrap();
        let shutdown = reader.finish();
        let (point, coverage) = settle(Ok(reading), shutdown);
        let point = point.unwrap();
        assert!(point.replicas().is_empty());
        assert_eq!(point.channels.len(), 1);
        assert_eq!(coverage.outcomes()[0].state, SourceState::Collected);
        assert_eq!(reader.queries.len(), 1);
        assert_eq!(reader.closed, 1);
    });
}
