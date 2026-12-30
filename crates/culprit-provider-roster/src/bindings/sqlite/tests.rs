use super::*;
use crate::{QuerySession, ScanSource, TelemetryProvider};
use culprit_model::{
    CaptureIdentity, advice_sql::for_any_reader, error::Result, error_detail::CollectionStop, interactive::ExplainMode,
    snapshot_options::SnapshotOptions,
};
use culprit_protocol::provider_observation::ProviderReadKind;
use culprit_protocol::provider_observation::{ProviderReadCoverage, ProviderReadDisposition, ProviderSetupAccounting};
use culprit_protocol::{CollectionBudget, CollectionSubject, CollectionTarget, SourceShutdown, TelemetryStream};

use crate::{ProviderReadContext, ProviderReadObservation, TelemetryRequest};
use culprit_core::telemetry::*;
use culprit_model::error::ErrorCode;
use culprit_protocol::connection::ConnectionSpec;
use std::{path::PathBuf, time::Duration};

use rusqlite::Connection;

pub(super) fn owner() -> Engine {
    let sqlite = culprit_portable_roster::engine_ids::SQLITE;
    culprit_portable_roster::builtin_roster().require(&sqlite).unwrap()
}

pub(super) fn open(spec: &ConnectionSpec) -> Result<SqliteBinding> {
    SqliteBinding::open(spec, owner(), ProviderReadContext::unobserved())
}

/// A dataset that only another engine has.
pub(super) fn foreign_dataset() -> SnapshotDataset {
    serde_json::from_str(r#"{"mssql":"task-space"}"#).unwrap()
}

#[test]
fn unsupported_task_space_is_refused_before_opening_the_native_file() {
    let provider = open(&ConnectionSpec {
        database: Some(std::env::temp_dir().join("culprit-unopened-task-space.sqlite").to_string_lossy().into()),
        ..Default::default()
    })
    .unwrap();
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(foreign_dataset()),
        budget: CollectionBudget::default(),
    };
    assert_eq!(
        provider.telemetry_source(TelemetryRequest::Ordinary(&request)).err().unwrap().code,
        ErrorCode::Unsupported
    );
}

pub(super) struct Fixture(PathBuf);
impl Fixture {
    fn new(journal: &str) -> Self {
        Self::with(&format!(
            "PRAGMA journal_mode={journal}; CREATE TABLE items(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT CHECK(length(name)>0)); CREATE INDEX ix_name ON items(name); INSERT INTO items(name) VALUES ('private-value'); ANALYZE;"
        ))
    }
    pub(super) fn with(contents: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let sequence = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let path =
            std::env::temp_dir().join(format!("culprit-export-{}-{nonce}-{sequence}.sqlite", std::process::id()));
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(contents).unwrap();
        Self(path)
    }
    pub(super) async fn that_nobody_may_write<T>(&self, work: impl AsyncFnOnce() -> T) -> T {
        let before = std::fs::metadata(&self.0).unwrap().permissions();
        let mut closed = before.clone();
        closed.set_readonly(true);
        std::fs::set_permissions(&self.0, closed).unwrap();
        let done = work().await;
        std::fs::set_permissions(&self.0, before).unwrap();
        done
    }
    pub(super) fn source(&self, request: &CollectionRequest) -> Box<TelemetrySource> {
        open(&ConnectionSpec { database: Some(self.0.to_string_lossy().into()), ..Default::default() })
            .unwrap()
            .telemetry_source(TelemetryRequest::Ordinary(request))
            .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        let _ = std::fs::remove_file(self.0.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(self.0.with_extension("sqlite-shm"));
    }
}

pub(super) fn generous_metadata_budget() -> CollectionBudget {
    let limits = CollectionBudget::upper_limits();
    CollectionBudget {
        statement_timeout_ms: limits.statement_timeout_ms,
        total_timeout_ms: limits.total_timeout_ms,
        ..Default::default()
    }
}

#[tokio::test]
async fn run_refuses_to_explain_a_pragma_without_changing_temp_directory() {
    use rusqlite::OptionalExtension;

    // Isolate SQLite's process-wide setting even if the boundary regresses.
    const CHILD: &str = "CULPRIT_SQLITE_EXPLAIN_PRAGMA_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let (_, module) = module_path!().split_once("::").expect("the SQLite test lives in a module");
        let test = format!("{module}::run_refuses_to_explain_a_pragma_without_changing_temp_directory");
        let mut command = culprit_process::fixture::test_process_command(&test);
        command.env(CHILD, "1");
        let output = culprit_process::run_output(command).await.unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success() && stdout.contains("1 passed"), "{stdout}");
        return;
    }

    let temp_directory = || {
        Connection::open_in_memory()
            .unwrap()
            .query_row("PRAGMA temp_store_directory", [], |row| row.get::<_, String>(0))
            .optional()
            .unwrap()
    };
    let file = Fixture::new("DELETE");
    let path = &file.0;
    let directory = path.parent().unwrap().to_str().unwrap().replace('\'', "''");
    let provider =
        open(&ConnectionSpec { database: Some(path.to_str().unwrap().into()), ..Default::default() }).unwrap();
    let before = temp_directory();
    let result = provider.run(&format!("EXPLAIN PRAGMA temp_store_directory = '{directory}'"), 1).await;
    let after = temp_directory();
    assert_eq!(before, after);
    let error = result.unwrap_err();
    assert_eq!(error.code, ErrorCode::PermissionDenied);
    assert_eq!(error.message, culprit_model::t!("engine.execution.reads_only"));
}

#[tokio::test]
async fn file_scan_and_retained_settings_keep_the_same_verified_owner() {
    let fixture = Fixture::new("WAL");
    let roster = culprit_portable_roster::builtin_subset(&[
        culprit_portable_roster::engine_ids::SQLITE,
        culprit_portable_roster::engine_ids::POSTGRES,
    ])
    .unwrap();
    let sqlite = roster.require(&culprit_portable_roster::engine_ids::SQLITE).unwrap();
    let postgres = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
    let provider = open(&ConnectionSpec {
        engine: Some(sqlite.id()),
        database: Some(fixture.0.to_string_lossy().into()),
        ..Default::default()
    })
    .unwrap();
    let plan = provider.explain("SELECT name FROM items WHERE id = ?", ExplainMode::Estimated).await.unwrap();
    assert_eq!(plan.engine_id(), &sqlite.id());
    assert!(plan.facts.generic_plan_reason.is_some());
    assert!(plan.view.is_some() && plan.insights.is_some());
    let options = culprit_model::snapshot_options::SnapshotOptions::default();
    let wrong_owner = provider.acquire("file", &options).await.unwrap();
    assert!(wrong_owner.compose(postgres, &roster).is_err());
    let scan = provider.acquire("file", &options).await.unwrap().compose(sqlite, &roster).unwrap();
    assert_eq!(scan.setting("journal_mode").unwrap().value, "wal");
    assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);

    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Settings),
        budget: generous_metadata_budget(),
    };
    let mut source = fixture.source(&request);
    let initial = source.describe().await.unwrap();
    assert_eq!(initial.target.database(), scan.identity.as_ref());
    let CollectionRead::Page { records, next_cursor: None } =
        source.read_page(TelemetryStream::SettingObservations, None).await.unwrap()
    else {
        panic!("one declared settings page");
    };
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    let capture = CaptureIdentity { observation_id: "declared-file-settings".into(), revision: None };
    for record in records {
        let expected = ExportedRecord::new_in(&completed, &capture, record, sqlite).unwrap();
        let bytes = serde_json::to_vec(&expected).unwrap();
        let replayed: ExportedRecord = serde_json::from_slice(&bytes).unwrap();
        replayed.record.validate_retained_native_row(&completed).unwrap();
        assert_eq!(serde_json::to_vec(&replayed).unwrap(), bytes);
        let mut relabelled = completed.clone();
        let CollectionTarget::Database(target) = &mut relabelled.target else { panic!("expected file target") };
        target.engine = postgres.id();
        assert!(replayed.record.validate_retained_native_row(&relabelled).is_err());
    }
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn file_snapshots_close_before_paging_and_keep_native_values_private() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    for mode in ["DELETE", "WAL"] {
        let fixture = Fixture::new(mode);
        for dataset in [
            SnapshotDataset::Settings,
            SnapshotDataset::Operational,
            SnapshotDataset::Tables,
            SnapshotDataset::Indexes,
            SnapshotDataset::Columns,
            SnapshotDataset::ForeignKeys,
            SnapshotDataset::Objects,
            SnapshotDataset::Triggers,
            SnapshotDataset::Statistics,
            SnapshotDataset::Sequences,
        ] {
            let request = CollectionRequest {
                subject: culprit_protocol::CollectionSubject::Database,
                selection: CollectionSelection::plain_snapshot(dataset),
                budget: CollectionBudget { page_rows: 1, ..generous_metadata_budget() },
            };
            let mut source = fixture.source(&request);
            assert_eq!(source.query_count(), 0);
            let initial = source.describe().await.unwrap();
            let metrics = source.read_metrics().unwrap();
            assert_eq!(metrics.active_tasks, 0);
            assert_eq!(
                metrics.templates.iter().map(|template| template.completed_tasks).sum::<u32>(),
                source.query_count()
            );
            let templates = serde_json::to_string(&metrics).unwrap();
            for statement in ["PRAGMA …", "\"BEGIN DEFERRED\"", "\"ROLLBACK\""] {
                assert!(templates.contains(statement), "{statement}: {templates}");
            }
            // A reader retained while destination paging stalls must not hold up a rollback-journal commit.
            let writer = Connection::open(&fixture.0).unwrap();
            writer.busy_timeout(Duration::from_millis(20)).unwrap();
            writer.execute("UPDATE items SET name='private-value'", []).unwrap();
            let mut cursor = None;
            let (mut stored, mut shown) = (String::new(), String::new());
            loop {
                let CollectionRead::Page { records, next_cursor } = source
                    .read_page(dataset.stream(), cursor.as_deref())
                    .await
                    .unwrap_or_else(|error| panic!("{dataset:?}: {error:?}"))
                else {
                    panic!()
                };
                assert!(records.len() <= request.budget.page_rows as usize);
                assert!(records.iter().all(|record| record.stream() == dataset.stream()));
                assert!(records.iter().all(TelemetryRecord::is_valid), "{dataset:?}: {records:?}");
                for record in &records {
                    ExportedRecord::new_in(
                        &initial,
                        &CaptureIdentity { observation_id: "file-fixture".into(), revision: None },
                        record.clone(),
                        roster.require(&initial.target.engine()).unwrap(),
                    )
                    .unwrap();
                }
                stored += &serde_json::to_string(&records).unwrap();
                shown += &for_any_reader(|| serde_json::to_string(&records)).unwrap();
                cursor = next_cursor;
                if cursor.is_none() {
                    break;
                }
            }
            assert!(!stored.contains("private-value"));
            // The SQL of an index can have a value too, so only a store gets the digest that tells its versions apart.
            let version = culprit_model::plan::digest(b"CREATE INDEX ix_name ON items(name)");
            let has_indexes = matches!(dataset, SnapshotDataset::Indexes | SnapshotDataset::Objects);
            assert_eq!(stored.contains(&version), has_indexes, "{dataset:?}");
            assert!(!shown.contains(&version), "{dataset:?}");
            let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
            assert!(completed.observation.covers_request(), "{dataset:?}: {:?}", completed.observation);
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
        }
    }
}
#[tokio::test]
async fn selected_statistics_distinguish_an_absent_source_from_an_observed_empty_source() {
    use culprit_model::SourceState;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("statistics.sqlite");
    let writer = Connection::open(&path).unwrap();
    let provider =
        open(&ConnectionSpec { database: Some(path.to_string_lossy().into()), ..Default::default() }).unwrap();
    let dataset = SnapshotDataset::Statistics;
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(dataset),
        budget: generous_metadata_budget(),
    };
    for (sql, state, complete) in [
        ("CREATE TABLE items(id INTEGER PRIMARY KEY)", SourceState::NotApplicable, false),
        ("ANALYZE", SourceState::Empty, true),
    ] {
        writer.execute_batch(sql).unwrap();
        let mut source = provider.telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
        let initial = source.describe().await.unwrap();
        let CollectionRead::Page { records, next_cursor: None } =
            source.read_page(dataset.stream(), None).await.unwrap()
        else {
            panic!("empty statistics must finish in one page")
        };
        assert!(records.is_empty());
        let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
        let [coverage] = completed.observation.snapshot().unwrap().sources.as_slice() else {
            panic!("expected only statistics coverage")
        };
        assert_eq!((coverage.state, coverage.complete_scope, coverage.records), (state, complete, 0));
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn file_replacement_invalidates_the_observation() {
    let fixture = Fixture::new("DELETE");
    let request = CollectionRequest {
        subject: culprit_protocol::CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Settings),
        budget: generous_metadata_budget(),
    };
    let mut source = fixture.source(&request);
    let initial = source.describe().await.unwrap();
    let old = fixture.0.with_extension("old");
    std::fs::rename(&fixture.0, &old).unwrap();
    drop(Connection::open(&fixture.0).unwrap());
    source.read_page(SnapshotDataset::Settings.stream(), None).await.unwrap();
    assert!(initial.completed(source.finish().await.unwrap()).unwrap().is_none());
    std::fs::remove_file(old).unwrap();
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn query_limit_preserves_failed_read_accounting_and_still_rolls_back_and_closes() {
    // Render the expected error before SQLite starts its deadline. The first message loads all language catalogs.
    let expected = CollectionStop::QueryLimit.error();
    let fixture = Fixture::new("DELETE");
    let request = CollectionRequest {
        subject: culprit_protocol::CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Settings),
        budget: CollectionBudget { max_queries: 4, ..generous_metadata_budget() },
    };
    let mut source = fixture.source(&request);
    assert_eq!(source.describe().await.unwrap_err().detail, expected.detail);
    assert_eq!(source.query_count(), 5, "four admitted statements plus mandatory rollback");
    let metrics = source.read_metrics().unwrap();
    assert_eq!(metrics.active_tasks, 0);
    assert!(serde_json::to_string(&metrics).unwrap().contains("ROLLBACK"));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    Connection::open(&fixture.0).unwrap().execute("UPDATE items SET name='writer-after-failure'", []).unwrap();
}

#[tokio::test]
async fn a_requested_shared_profile_is_explicitly_unsupported_while_file_evidence_stays_readable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shared-profile.sqlite");
    let connection = Connection::open(&path).unwrap();
    connection.execute_batch("CREATE TABLE profile_fixture(id INTEGER PRIMARY KEY,value TEXT);INSERT INTO profile_fixture(value) VALUES('owned fixture');").unwrap();
    drop(connection);
    let original = std::fs::read(&path).unwrap();
    let provider = open(&ConnectionSpec {
        engine: Some(culprit_portable_roster::engine_ids::SQLITE),
        database: Some(path.to_str().unwrap().into()),
        ..Default::default()
    })
    .unwrap();
    let ordinary = provider
        .acquire("file", &SnapshotOptions::default())
        .await
        .and_then(|input| input.compose(provider.engine(), &culprit_portable_roster::builtin_roster()))
        .unwrap();
    assert!(ordinary.sources.iter().all(|source| source.source != culprit_core::source_id::SHARED_RESOURCE_DETAILS));
    let options =
        SnapshotOptions { collect_shared_resources: true, collect_request_memory: true, ..Default::default() };
    let requested = provider
        .acquire("file", &options)
        .await
        .and_then(|input| input.compose(provider.engine(), &culprit_portable_roster::builtin_roster()))
        .unwrap();
    assert_eq!(ordinary.options.as_ref(), Some(&SnapshotOptions::default()));
    assert_eq!(requested.options.as_ref(), Some(&options));
    let outcome = requested
        .sources
        .iter()
        .find(|source| source.source == culprit_core::source_id::SHARED_RESOURCE_DETAILS)
        .unwrap();
    assert_eq!(outcome.state, culprit_model::coverage::SourceState::Unavailable);
    assert!(outcome.reason.as_ref().and_then(culprit_model::LocalizedText::source).is_some());
    let outcome = requested
        .sources
        .iter()
        .find(|source| source.source == culprit_core::source_id::CURRENT_REQUEST_MEMORY)
        .unwrap();
    assert_eq!(outcome.state, culprit_model::coverage::SourceState::Unavailable);
    assert!(outcome.reason.as_ref().and_then(culprit_model::LocalizedText::source).is_some());
    assert!(requested.tables.iter().any(|table| table.name == "profile_fixture"));
    assert_eq!(ordinary.tables.len(), requested.tables.len());
    assert!(requested.pressure.is_none() && requested.resources.is_empty());
    assert_eq!(std::fs::read(&path).unwrap(), original);
    assert_eq!(provider.source_shutdown(), culprit_protocol::SourceShutdown::Quiescent);
    drop(provider);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn archive_sources_match_provider_coverage() {
    use culprit_sqlite_host::native::sources::ALL;
    use std::collections::BTreeSet;
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&culprit_portable_roster::engine_ids::SQLITE).unwrap();
    let declared = culprit_core::own_policies(&owner.id()).sources.archive.iter().copied().collect::<BTreeSet<_>>();
    let mut expected = ALL.iter().map(|source| source.name).collect::<BTreeSet<_>>();
    expected.extend(culprit_core::source_id::ARCHIVE_FRAMEWORK_SOURCES);
    assert_eq!(declared, expected);
}

#[tokio::test]
async fn original_file_owner_reports_setup_but_keeps_direct_statements_explicitly_partial() {
    let fixture = Fixture::new("DELETE");
    let owner =
        ProviderReadObservation::begin("0123456789abcdef0123456789abcdef".into(), ProviderReadKind::Probe).unwrap();
    let operation = owner.operation().unwrap();
    let context = operation.context();
    let binding = SqliteBinding::open(
        &ConnectionSpec { database: Some(fixture.0.to_string_lossy().into()), ..Default::default() },
        self::owner(),
        context,
    )
    .unwrap();
    let result = binding.run("SELECT 'private-direct-canary'", 1).await.unwrap();
    assert_eq!(result.rows[0][0], "private-direct-canary");
    assert_eq!(binding.source_shutdown(), SourceShutdown::Quiescent);
    let _ = operation.source_finished(
        &Ok::<(), culprit_model::error::Error>(()),
        ProviderReadDisposition::Quiescent,
        Ok(()),
    );
    let attempt = owner.finish(Ok(()));
    let summary = attempt.acquisition().unwrap();
    assert!(summary.is_valid());
    assert!(matches!(summary.coverage, ProviderReadCoverage::Partial { .. }));
    assert_eq!(summary.readers[0].queries, Some(2));
    assert_eq!(summary.readers[0].setup_accounting, ProviderSetupAccounting::IncludedInReaderWork);
    assert!(!serde_json::to_string(summary).unwrap().contains("private-direct-canary"));
}
