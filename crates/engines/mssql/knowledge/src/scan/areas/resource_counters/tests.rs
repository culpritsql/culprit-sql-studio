use super::fixture::{state, successful};
use super::*;
use crate::resources::reads::memory_clerks::fixture::row as memory_row;
use crate::resources::reads::schedulers::fixture::{fixture_columns, schedulers_row as scheduler_row};
use crate::row::Val;
use crate::session::scripted::FakeRead;
use culprit_model::{Error, ErrorCode, SourceState};
use culprit_protocol::{CollectionStop, SourceShutdown};

mod instance_resources;

#[tokio::test]
async fn the_default_policy_adds_no_queries_and_records_sources_as_not_requested() {
    let mut reader = FakeRead::new(vec![]);
    let SharedResourceRead { counters, instance_resources, coverage } =
        collect_from(&mut reader, false, true, true, None).await;
    assert!(counters.is_none() && instance_resources.is_none());
    assert!(reader.calls.is_empty());
    assert_eq!(reader.closed, 0);
    assert_eq!(state(&coverage, sources::MEMORY_CLERKS.name), SourceState::NotApplicable);
    assert_eq!(state(&coverage, sources::SCHEDULERS.name), SourceState::NotApplicable);
    assert_eq!(state(&coverage, INSTANCE_RESOURCES_SOURCE), SourceState::NotApplicable);
}

#[tokio::test]
async fn an_unconfirmed_shutdown_discards_every_staged_source_instead_of_exporting_apparent_success() {
    let mut reader = successful();
    reader.shutdown = SourceShutdown::Unconfirmed;
    let SharedResourceRead { counters, coverage, .. } = collect_from(&mut reader, true, true, false, None).await;
    assert!(counters.is_none());
    assert_eq!(state(&coverage, sources::MEMORY_CLERKS.name), SourceState::Unavailable);
    assert_eq!(state(&coverage, sources::SCHEDULERS.name), SourceState::Unavailable);
    assert_eq!(reader.closed, 1);
    assert_eq!(reader.calls.len(), 3);
}

#[tokio::test]
async fn one_completed_permission_failure_does_not_erase_the_other_native_source() {
    let denied = || Error::new(ErrorCode::PermissionDenied, "fixture denied").into();
    for (replies, failed, available) in [
        (
            vec![Err(denied()), Ok(fixture_columns()), Ok(vec![scheduler_row()])],
            sources::MEMORY_CLERKS.name,
            sources::SCHEDULERS.name,
        ),
        (vec![Ok(vec![memory_row()]), Err(denied())], sources::SCHEDULERS.name, sources::MEMORY_CLERKS.name),
    ] {
        let mut reader = FakeRead::new(replies);
        let SharedResourceRead { counters, coverage, .. } = collect_from(&mut reader, true, true, false, None).await;
        assert_eq!(counters.unwrap().len(), 1);
        assert_eq!(state(&coverage, failed), SourceState::Unavailable);
        assert_eq!(state(&coverage, available), SourceState::Collected);
        assert_eq!(reader.closed, 1);
    }
}

#[tokio::test]
async fn a_deadline_or_uncertain_read_stops_further_queries_and_does_not_return_empty_measured_values() {
    for stop in [
        CollectionStop::TimedOut,
        CollectionStop::CancellationUnconfirmed,
        CollectionStop::QueryLimit,
        CollectionStop::ByteLimit,
        CollectionStop::PageLimit,
        CollectionStop::Pressure,
        CollectionStop::PressureUnavailable,
        CollectionStop::SourceChanged,
    ] {
        let mut reader = FakeRead::new(vec![Err(crate::session::ReadError::Stopped(stop))]);
        let SharedResourceRead { counters, coverage, .. } = collect_from(&mut reader, true, true, false, None).await;
        assert!(counters.is_none());
        assert_eq!(reader.calls.len(), 1);
        assert_eq!(reader.closed, 1);
        assert_eq!(state(&coverage, sources::MEMORY_CLERKS.name), SourceState::Unavailable);
        assert_eq!(state(&coverage, sources::SCHEDULERS.name), SourceState::Unavailable);
    }
}

#[tokio::test]
async fn authentication_or_transport_failures_do_not_start_an_independent_replacement_read() {
    for code in [ErrorCode::Timeout, ErrorCode::AuthFailed, ErrorCode::ConnectionFailed] {
        let mut reader = FakeRead::new(vec![Err(Error::new(code, "fixture native failure").into())]);
        let SharedResourceRead { counters, coverage, .. } = collect_from(&mut reader, true, true, false, None).await;
        assert!(counters.is_none());
        assert_eq!(reader.calls.len(), 1);
        assert_eq!(reader.closed, 1);
        assert_eq!(state(&coverage, sources::MEMORY_CLERKS.name), SourceState::Unavailable);
        assert_eq!(state(&coverage, sources::SCHEDULERS.name), SourceState::Unavailable);
    }
}

#[tokio::test]
async fn unsupported_memory_versions_do_not_probe_missing_columns_or_disable_supported_schedulers() {
    let mut reader = FakeRead::new(vec![Ok(fixture_columns()), Ok(vec![scheduler_row()])]);
    let SharedResourceRead { counters, coverage, .. } = collect_from(&mut reader, true, false, false, None).await;
    assert_eq!(counters.unwrap().len(), 1);
    assert_eq!(state(&coverage, sources::MEMORY_CLERKS.name), SourceState::NotApplicable);
    assert_eq!(state(&coverage, sources::SCHEDULERS.name), SourceState::Collected);
    assert_eq!(reader.calls.len(), 2);
    assert!(reader.calls.iter().all(|call| !call.sql.contains("sys.dm_os_memory_clerks")));
}

#[tokio::test]
async fn a_native_source_overflow_is_not_truncated_into_healthy_or_zero_allocation() {
    let mut reader = FakeRead::new(vec![
        Ok(vec![memory_row(); MAX_ROWS_PER_SOURCE + 1]),
        Ok(fixture_columns()),
        Ok(vec![scheduler_row()]),
    ]);
    let SharedResourceRead { counters, coverage, .. } = collect_from(&mut reader, true, true, false, None).await;
    assert_eq!(counters.unwrap().len(), 1);
    assert_eq!(state(&coverage, sources::MEMORY_CLERKS.name), SourceState::Unavailable);
    assert_eq!(state(&coverage, sources::SCHEDULERS.name), SourceState::Collected);
    assert_eq!(reader.calls[0].limit, MAX_ROWS_PER_SOURCE);
}

/// A large server has more groups than the scan has room for. It keeps the largest ones, and the report says how many there
/// are.
#[tokio::test]
async fn a_long_list_of_memory_keeps_its_largest_groups_and_says_how_many_there_are() {
    let of_node = |node| {
        let numbers = [("memory_node_id", Val::Int(node)), ("all_groups", Val::Int(612))];
        crate::row::replace(&memory_row(), &numbers)
    };
    let largest = (0..MAX_ROWS_PER_SOURCE as i64).map(of_node).collect();
    let mut reader = FakeRead::new(vec![Ok(largest), Ok(fixture_columns()), Ok(vec![scheduler_row()])]);
    let SharedResourceRead { counters, coverage, .. } = collect_from(&mut reader, true, true, false, None).await;
    assert_eq!(counters.unwrap().len(), MAX_ROWS_PER_SOURCE + 1);
    let clerks = coverage.outcomes().into_iter().find(|one| one.source == sources::MEMORY_CLERKS.name).unwrap();
    assert_eq!(clerks.state, SourceState::Partial);
    let says = clerks.reason_text().unwrap();
    assert!(says.contains("500") && says.contains("612"), "{says}");
    assert_eq!(state(&coverage, sources::SCHEDULERS.name), SourceState::Collected);
}
