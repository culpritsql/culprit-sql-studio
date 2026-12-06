use culprit_core::{
    DatabaseIdentity, EngineAccess, SectionStatus, SnapshotDraft as Snapshot, SourceState,
    check::CheckEngines,
    coverage::CoverageExt as _,
    engine_ids,
    telemetry::{CollectionStop, SourceContinuity},
};
use culprit_mssql_provider::native_test_support::scan_inspection;

fn fresh_snapshot(database: &str) -> Snapshot {
    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.server.database = database.into();
    snapshot.identity = Some(DatabaseIdentity::server(engine_ids::MSSQL, database, "fixture.invalid", 1433, None));
    snapshot.observations.clear();
    snapshot.sources.clear();
    snapshot
}

async fn scan_snapshot(database: &str, active: i64, retained: i64, taken_at: &str) -> Snapshot {
    let mut snapshot = fresh_snapshot(database);
    snapshot.taken_at = taken_at.into();
    let read = scan_inspection::operational_scan_fixture(database, active, retained, false, false).await;
    let bound = culprit_core::facts::mssql::bind_operational_scan(&snapshot.server.database, read);
    snapshot.observations.extend(bound.observations);
    snapshot.suspect_pages = bound.suspect_pages;
    bound.coverage.append_to(&mut snapshot);
    snapshot
}

#[tokio::test]
async fn operational_scan_binding_preserves_spaces_files_unconfirmed_shutdown_and_partial_permission_denial() {
    let snapshot = scan_snapshot("sample", 0, 0, "2026-11-20T06:00:00Z").await;
    assert_eq!(snapshot.spaces().count(), 3);
    let read = culprit_core::facts::mssql::storage_read(&snapshot).unwrap();
    assert!(read.is_valid());
    assert_eq!(read.observations.len(), 4);
    assert!(read.context.native().is_none());
    assert!(snapshot.spaces().all(|space| space.origin.as_ref().and_then(|reference| read.space(reference)).is_some()));

    let mut unconfirmed = fresh_snapshot("sample");
    let raw = scan_inspection::operational_scan_fixture("sample", 0, 0, true, false).await;
    let bound = culprit_core::facts::mssql::bind_operational_scan(&unconfirmed.server.database, raw);
    unconfirmed.observations.extend(bound.observations);
    unconfirmed.suspect_pages = bound.suspect_pages;
    bound.coverage.append_to(&mut unconfirmed);
    assert!(unconfirmed.spaces().next().is_none());
    let history = unconfirmed.mssql_suspect_pages().unwrap();
    assert!(history.rows.is_empty() && !history.read_complete);
    let read = culprit_core::facts::mssql::storage_read(&unconfirmed).unwrap();
    assert!(read.observations.is_empty() && !read.read_complete);
    assert!(read.sources.iter().all(|source| source.state == SourceState::Unavailable
        && source.stopped == Some(CollectionStop::CancellationUnconfirmed)));

    let mut denied = fresh_snapshot("sample");
    let raw = scan_inspection::operational_scan_fixture("sample", 0, 0, false, true).await;
    let bound = culprit_core::facts::mssql::bind_operational_scan(&denied.server.database, raw);
    denied.observations.extend(bound.observations);
    denied.suspect_pages = bound.suspect_pages;
    bound.coverage.append_to(&mut denied);
    let read = culprit_core::facts::mssql::storage_read(&denied).unwrap();
    assert_eq!(read.observations.len(), 2);
    assert_eq!(
        read.sources.iter().find(|source| source.source == culprit_core::source_id::FILE_CAPACITY).unwrap().state,
        SourceState::Unavailable
    );
}

#[tokio::test]
async fn retained_history_edits_deletions_and_repaired_rows_cannot_become_new_events_between_scans() {
    let roster = culprit_portable_roster::builtin_roster();
    let check = culprit_core::analysis::all()
        .into_iter()
        .find(|check| check.info_in(CheckEngines::Admitted(&roster)).id == "operational-errors")
        .unwrap();
    // A status edit can grow the active subset without adding a row; deletion can shrink either population.
    for ((old_active, old_retained), (active, retained)) in
        [((1, 3), (3, 3)), ((3, 3), (1, 3)), ((1, 3), (20, 22)), ((0, 5), (0, 1)), ((2, 4), (2, 4))]
    {
        let previous = scan_snapshot("sample", old_active, old_retained, "2026-11-20T06:00:00Z").await;
        let mut current = scan_snapshot("sample", active, retained, "2026-11-20T07:00:00Z").await;
        assert!(previous.same_database(&current));
        let original = serde_json::to_value(current.mssql_suspect_pages()).unwrap();
        culprit_core::operations::compare(&previous, &mut current);
        assert_eq!(serde_json::to_value(current.mssql_suspect_pages()).unwrap(), original);
        assert!(previous.counters().next().is_none());
        assert!(current.counters().next().is_none());
        assert!(
            check
                .run_in(
                    &previous,
                    EngineAccess::admitted(roster.require(&engine_ids::MSSQL).unwrap()),
                    CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
                .is_empty()
        );
        assert!(
            check
                .run_in(
                    &current,
                    EngineAccess::admitted(roster.require(&engine_ids::MSSQL).unwrap()),
                    CheckEngines::Admitted(&roster).plans(),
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
        assert_eq!(report.header.status, SectionStatus::Collected);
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
        assert_eq!(read.description.continuity, SourceContinuity::Unverified);
    }
}

#[tokio::test]
async fn retained_history_unknown_identity_never_establishes_an_event_interval() {
    let previous = scan_snapshot("sample", 1, 3, "2026-11-20T06:00:00Z").await;
    let mut current = scan_snapshot("sample", 20, 22, "2026-11-20T07:00:00Z").await;
    current.identity = None;
    assert!(!previous.same_database(&current));
    culprit_core::operations::compare(&previous, &mut current);
    assert!(current.counters().next().is_none());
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
