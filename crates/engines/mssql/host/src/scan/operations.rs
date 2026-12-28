use super::super::MssqlBinding;
use super::harness::{binding, compose, denied, route_probe, scan_options};
use crate::{
    MssqlSnapshotDraftExt as _,
    telemetry::{
        CollectionRead, CollectionRequest, CollectionSelection, SnapshotDataset, SourceCompletion, StorageRead,
        TelemetryRecord,
    },
};
use culprit_core::SnapshotDraft as Snapshot;
use culprit_model::{
    CheckEngines, SectionStatus, Severity, coverage::SourceState, engine_access::EngineAccess,
    error_detail::CollectionStop, time::SourceContinuity,
};
use culprit_mssql::operations::reads::suspect_pages;
use culprit_mssql::resources::space::read::StoragePoint;
use culprit_mssql::row::Val;
use culprit_mssql_provider::native_test_support::{
    OwnedSourceFixture,
    scripted::{self, ScriptError, file_row, replace, space_row, temp_space_row},
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};
use culprit_provider_contract::{ProviderReads, TelemetryProvider, TelemetryRequest};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

#[derive(Clone, Copy)]
enum Mode {
    Normal,
    TimedOut,
    Unconfirmed,
    DeniedFiles,
}

async fn acquire_operations(
    database: &str,
    active: i64,
    retained: i64,
    mode: Mode,
) -> (culprit_model::error::Result<Snapshot>, SourceShutdown, usize) {
    let database_name = database.to_owned();
    let op_queries = Arc::new(AtomicUsize::new(0));
    let op_counter = op_queries.clone();
    let handler: scripted::ScanHandler = Arc::new(move |sql, _params, _limit| {
        if let Some(reply) = route_probe(sql, 3, &database_name) {
            return reply;
        }
        if sql.contains("FROM sys.dm_db_log_space_usage") {
            op_counter.fetch_add(1, Ordering::SeqCst);
            if matches!(mode, Mode::TimedOut) {
                return (Err(ScriptError::Stopped(CollectionStop::TimedOut)), None);
            }
            return (Ok(vec![replace(&space_row(), &[("database_name", Val::Text(database_name.clone()))])]), None);
        }
        if sql.contains("FROM sys.database_files df LEFT JOIN sys.filegroups") {
            op_counter.fetch_add(1, Ordering::SeqCst);
            if matches!(mode, Mode::DeniedFiles) {
                return (denied(), None);
            }
            return (
                Ok(vec![
                    replace(&space_row(), &[("database_name", Val::Text(database_name.clone()))]),
                    replace(&file_row(), &[("database_name", Val::Text(database_name.clone()))]),
                ]),
                None,
            );
        }
        if sql.contains("FROM tempdb.sys.dm_db_file_space_usage") {
            op_counter.fetch_add(1, Ordering::SeqCst);
            return (Ok(vec![temp_space_row()]), None);
        }
        if sql.contains("FROM sys.sequences") {
            op_counter.fetch_add(1, Ordering::SeqCst);
            return (Ok(vec![]), None);
        }
        if sql.contains("FROM msdb.dbo.suspect_pages") {
            op_counter.fetch_add(1, Ordering::SeqCst);
            let shutdown = matches!(mode, Mode::Unconfirmed).then_some(SourceShutdown::Unconfirmed);
            let history = suspect_pages::fixture::row(active, retained);
            return (Ok(vec![replace(&history, &[("database_name", Val::Text(database_name.clone()))])]), shutdown);
        }
        (denied(), None)
    });
    let driver = binding("fixture.invalid", handler);
    let result = driver.acquire(database, &scan_options()).await.map(compose);
    let shutdown = driver.source_shutdown();
    (result, shutdown, op_queries.load(Ordering::SeqCst))
}

async fn scan_snapshot(database: &str, active: i64, retained: i64, taken_at: &str) -> Snapshot {
    let (result, shutdown, queries) = acquire_operations(database, active, retained, Mode::Normal).await;
    assert_eq!(shutdown, SourceShutdown::Quiescent);
    assert_eq!(queries, 5);
    let mut snapshot = result.unwrap();
    snapshot.taken_at = taken_at.into();
    snapshot
}

#[tokio::test]
async fn operational_scan_binding_preserves_spaces_files_timeouts_unconfirmed_shutdown_and_partial_permission_denial() {
    let snapshot = scan_snapshot("sample", 0, 0, "2026-11-20T06:00:00Z").await;
    assert_eq!(snapshot.spaces().count(), 3);
    let read = culprit_mssql::facts::scan::storage_read(&snapshot).unwrap();
    assert!(read.is_valid());
    assert_eq!(read.observations.len(), 4);
    assert!(read.context.native().is_none());
    assert!(snapshot.spaces().all(|space| space.origin.as_ref().and_then(|reference| read.space(reference)).is_some()));

    let (timed_out, shutdown, queries) = acquire_operations("sample", 0, 0, Mode::TimedOut).await;
    assert_eq!(shutdown, SourceShutdown::Quiescent);
    assert_eq!(queries, 1, "terminal timeout must stop remaining operational queries");
    let timed_out = timed_out.unwrap();
    assert!(timed_out.spaces().next().is_none());
    let history = timed_out.mssql_suspect_pages().unwrap();
    assert!(history.rows.is_empty() && !history.read_complete);
    let read = culprit_mssql::facts::scan::storage_read(&timed_out).unwrap();
    assert!(!read.read_complete);
    assert!(read.observations.is_empty());
    assert!(!read.sources.is_empty());
    assert!(read.sources.iter().all(|source| {
        source.state == SourceState::Unavailable && source.stopped == Some(CollectionStop::TimedOut)
    }));

    let (unconfirmed, shutdown, queries) = acquire_operations("sample", 0, 0, Mode::Unconfirmed).await;
    assert_eq!(queries, 5);
    assert_eq!(shutdown, SourceShutdown::Unconfirmed);
    assert_eq!(CollectionStop::from_error(&unconfirmed.unwrap_err()), CollectionStop::CancellationUnconfirmed);

    let (denied_files, shutdown, queries) = acquire_operations("sample", 0, 0, Mode::DeniedFiles).await;
    assert_eq!(shutdown, SourceShutdown::Quiescent);
    assert_eq!(queries, 5);
    let denied_files = denied_files.unwrap();
    let read = culprit_mssql::facts::scan::storage_read(&denied_files).unwrap();
    assert_eq!(read.observations.len(), 2);
    assert_eq!(
        read.sources.iter().find(|source| source.source == culprit_core::source_id::FILE_CAPACITY).unwrap().state,
        SourceState::Unavailable
    );
}

/// What the report of the scan says about the pages that the server suspects.
fn pages_section(scan: &Snapshot) -> culprit_model::GenericSection {
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    let report = culprit_core::analysis::analyze_admitted(scan.clone(), &[], &roster, owner).unwrap();
    report.sections.section(culprit_mssql::suspect_pages::SOURCE).unwrap().clone()
}

#[tokio::test]
async fn retained_history_statuses_stay_visible_without_becoming_cumulative_checksum_failures() {
    let roster = culprit_portable_roster::builtin_roster();
    for (active, total) in [(0, 3), (2, 4)] {
        let snapshot = scan_snapshot("sample", active, total, "2026-11-20T06:00:00Z").await;
        let point = &snapshot.mssql_suspect_pages().unwrap().rows[0].row;
        assert_eq!(point.retained_rows.get(), total as u64);
        assert_eq!(point.active_rows.get(), active as u64);
        assert!(snapshot.counters().next().is_none());
        let owner = roster.require(&engine_ids::MSSQL).unwrap();
        let report = culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap();
        let damaged: Vec<_> = report.findings.iter().filter(|finding| finding.check == "damaged-pages").collect();
        assert_eq!(damaged.len(), usize::from(active > 0), "a repaired page needs nothing any more");
        assert!(damaged.iter().all(|finding| finding.severity == Severity::High));
    }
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
        let report = pages_section(&current);
        assert_eq!(
            report.value("active_rows").map(culprit_model::SectionCell::shown).as_deref(),
            Some(active.to_string().as_str())
        );
        assert_eq!(
            report.value("retained_rows").map(culprit_model::SectionCell::shown).as_deref(),
            Some(retained.to_string().as_str())
        );
        assert_eq!(report.value("native_database_id").map(culprit_model::SectionCell::shown).as_deref(), Some("7"));
        assert_eq!(report.header.status, SectionStatus::Collected);
        assert_eq!(report.header.observed_rows, Some(1));
        for limitation in [
            culprit_model::t!("view.suspect_pages.limit.editable"),
            culprit_model::t!("view.suspect_pages.limit.incarnation"),
            culprit_model::t!("view.suspect_pages.limit.zero"),
        ] {
            assert!(report.header.limitations.iter().any(|message| message.to_string() == limitation));
        }
        assert_eq!(
            report.body.summary.as_ref().unwrap().to_string(),
            culprit_model::t!(
                "view.suspect_pages.recorded",
                retained = culprit_model::format::digits(retained.to_string()),
                active = culprit_model::format::digits(active.to_string())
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
    let report = pages_section(&current);
    assert_eq!(report.value("active_rows").map(culprit_model::SectionCell::shown).as_deref(), Some("20"));
    assert_eq!(report.value("retained_rows").map(culprit_model::SectionCell::shown).as_deref(), Some("22"));
    assert!(
        report
            .header
            .limitations
            .iter()
            .any(|limit| limit.to_string() == culprit_model::t!("view.suspect_pages.limit.incarnation"))
    );
    assert!(
        report
            .header
            .limitations
            .iter()
            .any(|limit| limit.to_string() == culprit_model::t!("view.suspect_pages.limit.zero"))
    );
}

#[tokio::test]
#[ignore = "requires disposable loopback SQL Server and CULPRIT_MSSQL_SOURCE_TEST_PORT / CULPRIT_MSSQL_SOURCE_TEST_PASSWORD"]
async fn owned_storage_acquisition_and_operational_source_compose_valid_storage_read() {
    let fixture = OwnedSourceFixture::open("culprit-storage-source").await.unwrap();
    let driver = MssqlBinding(fixture.provider());
    let snapshot = compose(driver.acquire("fixture", &scan_options()).await.unwrap());
    let scan_read = culprit_mssql::facts::scan::storage_read(&snapshot).unwrap();
    assert!(scan_read.is_valid(), "composed scan StorageRead must be valid: {scan_read:?}");
    assert!(scan_read.observations.iter().all(|row| row.is_valid()));
    assert!(
        scan_read.observations.iter().any(|row| {
            row.source == culprit_core::source_id::FILE_CAPACITY
                && matches!(
                    &row.body,
                    StoragePoint::DatabaseFile(file)
                        if file.database == fixture.database() && file.fits_target(&scan_read.target)
                )
        }),
        "composed scan StorageRead must retain owned database files"
    );
    assert!(
        snapshot.spaces().all(|space| space.origin.as_ref().and_then(|reference| scan_read.space(reference)).is_some())
    );

    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: CollectionBudget::default(),
    };
    let mut source = driver.telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    let description = source.describe().await.unwrap();
    let mut cursor = None;
    let mut observations = Vec::new();
    loop {
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::OperationalSamples, cursor.as_deref()).await.unwrap()
        else {
            panic!("expected operational sample page");
        };
        for record in records {
            if let TelemetryRecord::Operational(row) = record {
                assert!(row.is_valid());
                observations.push(row);
            }
        }
        cursor = next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let stream_read = StorageRead::from_source(&description, &observations, true).unwrap();
    assert!(stream_read.is_valid(), "operational stream StorageRead must be valid: {stream_read:?}");
    assert!(stream_read.context.native().is_some());
    assert!(stream_read.observations.iter().any(|row| {
        row.source == culprit_core::source_id::FILE_CAPACITY
            && matches!(
                &row.body,
                StoragePoint::DatabaseFile(file)
                    if file.database == fixture.database() && file.fits_target(&stream_read.target)
            )
    }));
    assert_eq!(driver.source_shutdown(), SourceShutdown::Quiescent);
}
