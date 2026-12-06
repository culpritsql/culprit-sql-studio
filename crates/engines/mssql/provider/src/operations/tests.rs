use super::*;
use crate::{
    operations::native::test_support::{file_row, space_row, temp_space_row},
    resources::test_support::FakeRead,
    value::Rec,
};
use culprit_model::{DatabaseIdentity, Error, ErrorCode, ServerInfo};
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
        Ok(vec![native::suspect_pages::tests::row(0, 0)]),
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
    responses[1] = Err(crate::read::ReadError::Source(Error::new(ErrorCode::PermissionDenied, "denied")));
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
        rows[4] = Ok(vec![native::suspect_pages::tests::row(active, total)]);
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

// Temporary helper retained solely for Builder B's `telemetry/state/suspect_pages/tests.rs`.
pub(crate) async fn scan_suspect_pages(
    row: Rec,
    taken_at: &str,
    target: CollectionTarget,
) -> culprit_core::SnapshotDraft {
    use culprit_core::coverage::CoverageExt as _;
    let mut responses = replies();
    let database = &target.database().expect("database-scoped scan").database;
    for response in &mut responses[..2] {
        for point in response.as_mut().expect("scripted database storage rows") {
            *point = crate::resources::test_support::replace(
                point,
                &[("database_name", crate::value::Val::Text(database.clone()))],
            );
        }
    }
    responses[4] = Ok(vec![row]);
    let mut io = FakeRead::new(responses);
    let mut snapshot: culprit_core::SnapshotDraft = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../../fixtures/mssql-demo.json"
    )))
    .unwrap();
    snapshot.observations.clear();
    snapshot.sources.clear();
    snapshot.identity = target.database().cloned();
    snapshot.server.database.clone_from(&snapshot.identity.as_ref().unwrap().database);
    snapshot.taken_at = taken_at.into();
    let probe = crate::probe::tests::probe(3, false);
    let read = collect_with(&mut io, &probe, target, &snapshot.server, snapshot.identity.as_ref()).await;
    let read = culprit_core::facts::mssql::bind_operational_scan(&snapshot.server.database, read);
    snapshot.observations.extend(read.observations);
    snapshot.suspect_pages = read.suspect_pages;
    read.coverage.append_to(&mut snapshot);
    assert_eq!(io.calls.len(), 5);
    assert_eq!(io.closed, 1);
    snapshot
}
