use super::*;
use crate::resources::test_support::FakeRead;
use crate::resources::test_support::refusal;
use crate::value::Rec;
use culprit_model::{DatabaseIdentity, ErrorCode, ServerInfo};
use culprit_mssql_knowledge::operations::reads::fixture::temp_space_row;
use culprit_mssql_knowledge::operations::reads::fixture::{file_row, space_row};
use culprit_protocol::{CollectionStop, CollectionTarget, SourceShutdown};

fn target() -> CollectionTarget {
    DatabaseIdentity::server(culprit_mssql_knowledge::ID, "sample", "fixture.invalid", 1433, None).into()
}
fn server(database: &str) -> ServerInfo {
    let mut probe = crate::probe::tests::probe(3, false);
    probe.database = database.into();
    crate::probe::server_info(&probe, vec![], vec![], crate::conn::standalone_owner())
}
fn replies() -> Vec<crate::read::ReadResult<Vec<Rec>>> {
    vec![
        Ok(vec![space_row()]),
        Ok(vec![space_row(), file_row()]),
        Ok(vec![temp_space_row()]),
        Ok(vec![]),
        Ok(vec![culprit_mssql_knowledge::operations::reads::suspect_pages::fixture::row(0, 0)]),
    ]
}

#[tokio::test]
async fn scan_and_operational_stream_reuse_the_same_exact_points_only_after_confirmed_close() {
    let mut io = FakeRead::new(replies());
    let mut probe = crate::probe::tests::probe(3, false);
    probe.database = "sample".into();
    let target = target();
    let identity = target.database().cloned();
    let read = collect_with(&mut io, &probe, target, &server("sample"), identity.as_ref()).await;
    assert_eq!(io.calls.len(), 5);
    assert_eq!(io.closed, 1);
    assert!(read.read_complete);
    assert!(read.context.as_ref().unwrap().native().is_none());
    let rows: usize = read.reads.iter().filter_map(|op| op.result.as_ref().ok()).map(|rows| rows.row_count()).sum();
    assert_eq!(rows, 5, "log space + filegroup space & file + temp space + suspect pages");
    assert!(read.suspect_pages.is_some());
}

#[tokio::test]
async fn version_admission_skips_unqualified_history_without_claiming_an_azure_database() {
    use culprit_model::SourceState;
    use culprit_mssql_knowledge::suspect_pages::READ;

    for (edition, major, state) in [
        (5, Some(12), SourceState::NotApplicable),
        (5, None, SourceState::NotApplicable),
        (3, None, SourceState::Unavailable),
        (6, Some(16), SourceState::Unavailable),
        (73, Some(16), SourceState::Unavailable),
    ] {
        let mut probe = crate::probe::tests::probe(edition, false);
        probe.database = "sample".into();
        probe.capabilities.major = major;
        let mut rows = replies();
        rows.truncate(4);
        let mut io = FakeRead::new(rows);
        let target = target();
        let identity = target.database().cloned();
        let read = collect_with(&mut io, &probe, target, &server("sample"), identity.as_ref()).await;
        assert_eq!(io.calls.len(), 4);
        assert_eq!(io.closed, 1);
        assert!(read.suspect_pages.is_none());
        let section = (READ.meaning)(None, &read.coverage).unwrap().unwrap();
        assert_eq!(section.source_state, state, "{edition}/{major:?}");
        let expected = if state == SourceState::NotApplicable {
            culprit_model::message!("provider.mssql.suspect_pages.not_applicable")
        } else {
            culprit_model::message!("view.suspect_pages.unsupported")
        };
        assert_eq!(section.unavailable_reason.unwrap().message(), expected);
        assert!(section.active_rows.is_none());
    }
}

#[tokio::test]
async fn uncertain_shutdown_discards_staged_positives_and_preserves_explicit_unavailable_sources() {
    let mut io = FakeRead::new(replies());
    io.shutdown = SourceShutdown::Unconfirmed;
    let probe = crate::probe::tests::probe(3, false);
    let target = target();
    let identity = target.database().cloned();
    let read = collect_with(&mut io, &probe, target, &server("sample"), identity.as_ref()).await;
    assert_eq!(io.closed, 1);
    assert!(!read.read_complete);
    let history = read.suspect_pages.as_ref().unwrap();
    assert!(history.rows.is_empty());
    assert!(!history.read_complete);
    let culprit_protocol::ObservationFrame::Snapshot { sources, .. } = &history.description.observation else {
        panic!("snapshot observation frame required");
    };
    assert!(sources.iter().all(|source| {
        source.state == culprit_model::SourceState::Unavailable
            && source.stopped == Some(CollectionStop::CancellationUnconfirmed)
    }));
    assert!(read.reads.iter().all(|op| {
        op.result
            .as_ref()
            .err()
            .is_some_and(|error| CollectionStop::from_error(error) == CollectionStop::CancellationUnconfirmed)
    }));
}

#[tokio::test]
async fn terminal_source_failure_stops_siblings_while_denied_metadata_keeps_independent_exact_points() {
    let mut io = FakeRead::new(vec![Err(crate::read::ReadError::Stopped(CollectionStop::TimedOut))]);
    let probe = crate::probe::tests::probe(3, false);
    let t = target();
    let identity = t.database().cloned();
    let read = collect_with(&mut io, &probe, t, &server("sample"), identity.as_ref()).await;
    assert_eq!(io.calls.len(), 1);
    assert_eq!(io.closed, 1);
    assert!(read.reads.iter().all(|op| {
        op.result.as_ref().err().is_some_and(|error| CollectionStop::from_error(error) == CollectionStop::TimedOut)
    }));
    let history = read.suspect_pages.as_ref().unwrap();
    assert!(history.rows.is_empty() && !history.read_complete);

    let mut responses = replies();
    responses[1] = Err(refusal(ErrorCode::PermissionDenied, 300));
    let mut io = FakeRead::new(responses);
    let t = target();
    let identity = t.database().cloned();
    let read = collect_with(&mut io, &probe, t, &server("sample"), identity.as_ref()).await;
    assert_eq!(io.calls.len(), 5);
    assert_eq!(io.closed, 1);
    let file_op = read.reads.iter().find(|op| op.source.name == crate::sources::FILE_CAPACITY.name).unwrap();
    assert_eq!(file_op.result.as_ref().err().unwrap().code, ErrorCode::PermissionDenied);
    let ok_spaces: usize = read
        .reads
        .iter()
        .filter(|op| op.source.name != crate::sources::SUSPECT_PAGES.name)
        .filter_map(|op| op.result.as_ref().ok())
        .map(|rows| rows.row_count())
        .sum();
    assert_eq!(ok_spaces, 2);
}

#[tokio::test]
async fn retained_history_statuses_stay_visible_without_becoming_cumulative_checksum_failures() {
    for (active, total) in [(0, 3), (2, 4)] {
        let mut rows = replies();
        rows[4] = Ok(vec![culprit_mssql_knowledge::operations::reads::suspect_pages::fixture::row(active, total)]);
        let mut io = FakeRead::new(rows);
        let probe = crate::probe::tests::probe(3, false);
        let t = target();
        let identity = t.database().cloned();
        let read = collect_with(&mut io, &probe, t, &server("sample"), identity.as_ref()).await;
        let point = &read.suspect_pages.unwrap().rows[0].row;
        assert_eq!(point.retained_rows.get(), total as u64);
        assert_eq!(point.active_rows.get(), active as u64);
        assert_eq!(io.calls.len(), 5);
        assert_eq!(io.closed, 1);
    }
}
