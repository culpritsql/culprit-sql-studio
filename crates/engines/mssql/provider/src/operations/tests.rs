use super::*;
use crate::{
    operations::native::test_support::{file_row, space_row, temp_space_row},
    resources::test_support::FakeRead,
    value::Rec,
};
use culprit_core::{SnapshotDraft as Snapshot, coverage::CoverageExt as _, engine_ids};

async fn collect_into_fixture(
    io: &mut FakeRead,
    probe: &crate::probe::Probe,
    target: CollectionTarget,
    snapshot: &mut Snapshot,
) {
    let read = collect_with(io, probe, target, &snapshot.server, snapshot.identity.as_ref()).await;
    let read = culprit_core::facts::mssql::bind_operational_scan(&snapshot.server.database, read);
    snapshot.observations.extend(read.observations);
    snapshot.suspect_pages = read.suspect_pages;
    read.coverage.append_to(snapshot);
}
use culprit_core::{SourceState, telemetry::*};
fn fresh_snapshot() -> Snapshot {
    let mut snapshot: Snapshot = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../../fixtures/mssql-demo.json"
    )))
    .unwrap();
    snapshot.server.database = "sample".into();
    snapshot.identity = target().database().cloned();
    snapshot.observations.clear();
    snapshot.sources.clear();
    snapshot
}
fn target() -> CollectionTarget {
    culprit_core::DatabaseIdentity::server(engine_ids::MSSQL, "sample", "fixture.invalid", 1433, None).into()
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
    let mut snapshot = fresh_snapshot();
    let mut probe = crate::probe::tests::probe(3, false);
    probe.database = "sample".into();
    collect_into_fixture(&mut io, &probe, target(), &mut snapshot).await;
    assert_eq!(io.calls.len(), 5);
    assert_eq!(io.closed, 1);
    assert_eq!(snapshot.spaces().count(), 3);
    let read = culprit_core::facts::mssql::storage_read(&snapshot).unwrap();
    assert!(read.is_valid());
    assert_eq!(read.observations.len(), 4);
    assert!(read.context.native().is_none());
    assert!(snapshot.spaces().all(|space| space.origin.as_ref().and_then(|reference| read.space(reference)).is_some()));
}
#[tokio::test]
async fn uncertain_shutdown_discards_staged_positives_and_preserves_explicit_unavailable_sources() {
    let mut io = FakeRead::new(replies());
    io.shutdown = SourceShutdown::Unconfirmed;
    let mut snapshot = fresh_snapshot();
    let probe = crate::probe::tests::probe(3, false);
    collect_into_fixture(&mut io, &probe, target(), &mut snapshot).await;
    assert_eq!(io.closed, 1);
    assert!((snapshot.spaces().next().is_none()));
    let history = snapshot.mssql_suspect_pages().unwrap();
    assert!(history.rows.is_empty());
    assert!(!history.read_complete);
    let read = culprit_core::facts::mssql::storage_read(&snapshot).unwrap();
    assert!(read.observations.is_empty());
    assert!(!read.read_complete);
    assert!(read.sources.iter().all(|source| source.state == SourceState::Unavailable
        && source.stopped == Some(CollectionStop::CancellationUnconfirmed)));
}
#[tokio::test]
async fn terminal_source_failure_stops_siblings_while_denied_metadata_keeps_independent_exact_points() {
    let mut io = FakeRead::new(vec![Err(crate::read::ReadError::Stopped(CollectionStop::TimedOut))]);
    let mut snapshot = fresh_snapshot();
    let probe = crate::probe::tests::probe(3, false);
    collect_into_fixture(&mut io, &probe, target(), &mut snapshot).await;
    assert_eq!(io.calls.len(), 1);
    assert_eq!(io.closed, 1);
    assert!(
        culprit_core::facts::mssql::storage_read(&snapshot)
            .unwrap()
            .sources
            .iter()
            .all(|source| source.stopped == Some(CollectionStop::TimedOut))
    );
    let mut responses = replies();
    responses[1] = Err(crate::read::ReadError::Source(culprit_core::Error::new(
        culprit_core::ErrorCode::PermissionDenied,
        "denied",
    )));
    let mut io = FakeRead::new(responses);
    let mut snapshot = fresh_snapshot();
    collect_into_fixture(&mut io, &probe, target(), &mut snapshot).await;
    assert_eq!(io.calls.len(), 5);
    assert_eq!(io.closed, 1);
    let read = culprit_core::facts::mssql::storage_read(&snapshot).unwrap();
    assert_eq!(read.observations.len(), 2);
    assert_eq!(
        read.sources.iter().find(|source| source.source == culprit_core::source_id::FILE_CAPACITY).unwrap().state,
        SourceState::Unavailable
    );
}

#[tokio::test]
async fn retained_history_statuses_stay_visible_without_becoming_cumulative_checksum_failures() {
    for (active, total) in [(0, 3), (2, 4)] {
        let mut rows = replies();
        rows[4] = Ok(vec![native::suspect_pages::tests::row(active, total)]);
        let mut io = FakeRead::new(rows);
        let mut snapshot = fresh_snapshot();
        let probe = crate::probe::tests::probe(3, false);
        collect_into_fixture(&mut io, &probe, target(), &mut snapshot).await;
        let point = &snapshot.mssql_suspect_pages().unwrap().rows[0].row;
        assert_eq!(point.retained_rows.get(), total as u64);
        assert_eq!(point.active_rows.get(), active as u64);
        assert!((snapshot.counters().next().is_none()));
        assert_eq!(io.calls.len(), 5);
        assert_eq!(io.closed, 1);
    }
}

async fn scan_retained_history(active: i64, retained: i64, at: &str) -> Snapshot {
    scan_suspect_pages(native::suspect_pages::tests::row(active, retained), at, target()).await
}

pub(crate) async fn scan_suspect_pages(row: Rec, taken_at: &str, target: CollectionTarget) -> Snapshot {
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
    let mut snapshot = fresh_snapshot();
    snapshot.identity = target.database().cloned();
    snapshot.server.database.clone_from(&snapshot.identity.as_ref().unwrap().database);
    snapshot.taken_at = taken_at.into();
    let probe = crate::probe::tests::probe(3, false);
    collect_into_fixture(&mut io, &probe, target, &mut snapshot).await;
    assert_eq!(io.calls.len(), 5);
    assert_eq!(io.closed, 1);
    snapshot
}

#[tokio::test]
async fn retained_history_edits_deletions_and_repaired_rows_cannot_become_new_events_between_scans() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let check = culprit_core::analysis::all()
        .into_iter()
        .find(|check| check.info_in(culprit_core::check::CheckEngines::Admitted(&roster)).id == "operational-errors")
        .unwrap();
    // A status edit can grow the active subset without adding a row; deletion can shrink either population.
    for ((old_active, old_retained), (active, retained)) in
        [((1, 3), (3, 3)), ((3, 3), (1, 3)), ((1, 3), (20, 22)), ((0, 5), (0, 1)), ((2, 4), (2, 4))]
    {
        let previous = scan_retained_history(old_active, old_retained, "2026-11-20T06:00:00Z").await;
        let mut current = scan_retained_history(active, retained, "2026-11-20T07:00:00Z").await;
        assert!(previous.same_database(&current));
        let original = serde_json::to_value(current.mssql_suspect_pages()).unwrap();
        culprit_core::operations::compare(&previous, &mut current);
        assert_eq!(serde_json::to_value(current.mssql_suspect_pages()).unwrap(), original);
        assert!((previous.counters().next().is_none()));
        assert!((current.counters().next().is_none()));
        assert!(
            check
                .run_in(
                    &previous,
                    culprit_core::EngineAccess::admitted(roster.require(&engine_ids::MSSQL).unwrap()),
                    culprit_core::check::CheckEngines::Admitted(&roster).plans()
                )
                .unwrap()
                .is_empty()
        );
        assert!(
            check
                .run_in(
                    &current,
                    culprit_core::EngineAccess::admitted(roster.require(&engine_ids::MSSQL).unwrap()),
                    culprit_core::check::CheckEngines::Admitted(&roster).plans()
                )
                .unwrap()
                .is_empty()
        );
        let report = culprit_core::analysis::suspect_pages::explain_snapshot(&current).unwrap().unwrap();
        assert_eq!(report.text("active_rows").map(ToString::to_string).as_deref(), Some(active.to_string().as_str()));
        assert_eq!(
            report.text("retained_rows").map(ToString::to_string).as_deref(),
            Some(retained.to_string().as_str())
        );
        assert_eq!(report.text("native_database_id").map(ToString::to_string).as_deref(), Some("7"));
        assert_eq!(report.header.status, culprit_core::SectionStatus::Collected);
        assert_eq!(report.header.observed_rows, Some(1));
        for limitation in [
            culprit_core::t!("view.suspect_pages.limit.editable"),
            culprit_core::t!("view.suspect_pages.limit.incarnation"),
            culprit_core::t!("view.suspect_pages.limit.zero"),
        ] {
            assert!(report.header.limitations.iter().any(|message| message.to_string() == limitation));
        }
        assert_eq!(
            report.body.summary.as_ref().unwrap().to_string(),
            culprit_core::t!(
                "view.suspect_pages.recorded",
                retained = culprit_core::format::digits(retained.to_string()),
                active = culprit_core::format::digits(active.to_string())
            )
        );
        let read = current.mssql_suspect_pages().unwrap();
        let culprit_protocol::ObservationFrame::Snapshot { observed_from, observed_until, .. } =
            &read.description.observation
        else {
            panic!("native read bounds required");
        };
        let point = &read.rows[0];
        assert_eq!(observed_from, &point.observed_at);
        assert_eq!(observed_until, &point.observed_at);
        assert_eq!(read.description.continuity, culprit_core::telemetry::SourceContinuity::Unverified);
    }
}

#[tokio::test]
async fn retained_history_unknown_identity_never_establishes_an_event_interval() {
    let previous = scan_retained_history(1, 3, "2026-11-20T06:00:00Z").await;
    let mut current = scan_retained_history(20, 22, "2026-11-20T07:00:00Z").await;
    current.identity = None;
    assert!(!previous.same_database(&current));
    culprit_core::operations::compare(&previous, &mut current);
    assert!((current.counters().next().is_none()));
    let report = culprit_core::analysis::suspect_pages::explain_snapshot(&current).unwrap().unwrap();
    assert_eq!(report.text("active_rows").map(ToString::to_string).as_deref(), Some("20"));
    assert_eq!(report.text("retained_rows").map(ToString::to_string).as_deref(), Some("22"));
    assert!(
        report
            .header
            .limitations
            .iter()
            .any(|limit| limit.to_string() == culprit_core::t!("view.suspect_pages.limit.incarnation"))
    );
    assert!(
        report
            .header
            .limitations
            .iter()
            .any(|limit| limit.to_string() == culprit_core::t!("view.suspect_pages.limit.zero"))
    );
}
