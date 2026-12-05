//! SQLite provider. A SQLite database is a file, not a server: Culprit opens it read-only and reads its schema,
//! settings and plans. SQLite keeps no statement statistics, sessions or waits, so those parts of a snapshot are
//! missing capabilities with the reason, never zeros. See `docs/providers/sqlite.md`.

mod collect;
mod file;
mod native;
mod plan;
mod read;
pub mod sources;
mod telemetry;
#[cfg(test)]
mod words;

use culprit_core::coverage::CoverageExt as _;
use culprit_core::engine_ids;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use culprit_core::{
    Ability, ConnectionSpec, Error, ErrorCode, ExplainMode, LiveState, Plan, Provider, Result, ResultSet, ServerInfo,
    SnapshotAcquisition, SnapshotOptions, t,
};
#[cfg(test)]
use rusqlite::Connection;

/// Static declarations from the same registrations used for bounded native file capture. No file is opened.
pub fn telemetry_recipes() -> Vec<culprit_core::telemetry::RecipeDescriptor> {
    telemetry::recipes::declarations()
}

/// Identity of this crate's collector and native-plan parser, including a build revision when supplied.
pub fn component_version() -> culprit_core::ComponentVersion {
    culprit_core::ComponentVersion::package(
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION"),
        option_env!("CULPRIT_BUILD_REVISION").or(option_env!("GITHUB_SHA")),
    )
}

fn native_roster() -> culprit_core::Roster {
    culprit_core::Roster::new([&culprit_sqlite_portable::PROFILE], &[&culprit_sqlite_portable::ID])
        .expect("one native profile has one engine id")
}

fn native_owner() -> culprit_core::ResolvedEngine {
    static OWNER: std::sync::OnceLock<culprit_core::ResolvedEngine> = std::sync::OnceLock::new();
    *OWNER.get_or_init(|| {
        native_roster().require(&culprit_sqlite_portable::ID).expect("the native profile admits its own id")
    })
}

pub struct SqliteProvider {
    path: PathBuf,
    environment: culprit_core::Environment,
    reader: read::FileReader,
    engine: culprit_core::ResolvedEngine,
}

impl SqliteProvider {
    pub fn with_read_context(mut self, context: culprit_core::ProviderReadContext) -> Result<Self> {
        if let Some(engine) = context.admitted_engine() {
            culprit_core::EngineAccess::admitted(engine).require_owner(engine_ids::SQLITE)?;
            self.engine = engine;
        }
        self.reader = self.reader.with_read_context(context);
        Ok(self)
    }

    pub fn new(spec: &ConnectionSpec) -> Result<Self> {
        Self::new_with_read_context(spec, culprit_core::ProviderReadContext::unobserved())
    }

    pub fn new_with_read_context(spec: &ConnectionSpec, context: culprit_core::ProviderReadContext) -> Result<Self> {
        let engine = match context.admitted_engine() {
            Some(engine) => {
                culprit_core::EngineAccess::admitted(engine).require_owner(engine_ids::SQLITE)?;
                culprit_core::ResolvedConnection::open(spec, engine)?;
                engine
            }
            None => native_owner(),
        };
        if spec.ssh.is_some() || spec.transport.is_some() {
            return Err(Error::new(ErrorCode::Unsupported, t!("provider.sqlite.open.no_ssh")));
        }
        let path = spec
            .database
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .ok_or_else(|| Error::invalid(t!("provider.sqlite.open.path_required")))?;
        let path = culprit_core::expand_home(path);
        Ok(SqliteProvider {
            reader: read::FileReader::new(path.clone()).with_read_context(context),
            path,
            environment: spec.environment,
            engine,
        })
    }
}

#[cfg(test)]
fn open(path: &std::path::Path) -> Result<Connection> {
    let conn = read::open(path)?;
    conn.busy_timeout(Duration::from_secs(2)).map_err(|e| map_error(&e))?;
    conn.execute_batch("PRAGMA query_only = 1;").map_err(|e| map_error(&e))?;
    Ok(conn)
}

pub(crate) fn map_error(error: &rusqlite::Error) -> Error {
    use culprit_core::error::DatabaseFailure as Class;
    use rusqlite::ErrorCode as Native;
    let (business_code, class) = match error.sqlite_error_code() {
        Some(Native::OperationInterrupted) => (ErrorCode::Timeout, Class::Cancelled),
        Some(Native::DatabaseBusy)
            if error.sqlite_error().is_some_and(|error| error.extended_code == rusqlite::ffi::SQLITE_BUSY_TIMEOUT) =>
        {
            (ErrorCode::Timeout, Class::Timeout)
        }
        Some(Native::DatabaseBusy | Native::DatabaseLocked) => (ErrorCode::Timeout, Class::Contention),
        Some(Native::ReadOnly | Native::PermissionDenied | Native::AuthorizationForStatementDenied) => {
            (ErrorCode::PermissionDenied, Class::Permission)
        }
        Some(Native::NotADatabase) => (ErrorCode::InvalidInput, Class::Other),
        Some(Native::CannotOpen) => (ErrorCode::ConnectionFailed, Class::Unavailable),
        _ => (ErrorCode::QueryFailed, Class::Other),
    };
    let code = error
        .sqlite_error()
        .and_then(|code| u32::try_from(code.extended_code).ok())
        .map(culprit_core::error::DatabaseCode::Number);
    let classified = Error::database(business_code, class, code).attach_native_detail(error.to_string());
    match class {
        Class::Cancelled => classified.with_hint(culprit_core::message!("provider.sqlite.error.interrupted.hint")),
        Class::Timeout | Class::Contention => {
            classified.with_hint(culprit_core::message!("provider.sqlite.error.busy.hint"))
        }
        Class::Permission => classified.with_hint(culprit_core::message!("provider.sqlite.error.read_only.hint")),
        _ => classified,
    }
}

/// The blocking task running SQLite's calls ended without an answer.
pub(crate) fn task_stopped() -> Error {
    Error::internal(culprit_core::message!("provider.sqlite.error.task_stopped"))
}

/// The pool of statement workers is closed.
pub(crate) fn execution_unavailable() -> Error {
    Error::internal(t!("provider.sqlite.error.unavailable"))
}

const STATEMENT_TIMEOUT: Duration = culprit_core::limits::QUERY_TIMEOUT;
#[cfg(test)]
async fn interactive<T: Send + 'static>(
    path: PathBuf,
    budget: Duration,
    operation: impl FnOnce(&Connection) -> Result<T> + Send + 'static,
) -> Result<T> {
    read::FileReader::new(path).execute(budget, move |conn, _| operation(conn)).await
}

#[async_trait]
impl culprit_core::TelemetryProvider for SqliteProvider {
    fn telemetry_source(
        &self,
        request: &culprit_core::telemetry::CollectionRequest,
    ) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
        Ok(Box::new(telemetry::source(self.reader.clone(), self.path.clone(), request)?))
    }
}

#[async_trait]
impl Provider for SqliteProvider {
    fn as_telemetry(&self) -> Option<&dyn culprit_core::TelemetryProvider> {
        Some(self)
    }

    fn collector_version(&self) -> culprit_core::ComponentVersion {
        component_version()
    }

    fn engine(&self) -> culprit_core::ResolvedEngine {
        self.engine
    }

    fn source_shutdown(&self) -> culprit_core::telemetry::SourceShutdown {
        self.reader.shutdown()
    }

    async fn probe(&self) -> Result<ServerInfo> {
        self.reader.execute(culprit_core::limits::OBSERVE_TIMEOUT, |conn, path| Ok(collect::probe(conn, path))).await
    }

    async fn acquire(&self, connection: &str, options: &SnapshotOptions) -> Result<SnapshotAcquisition> {
        options.require_default_workload_population()?;
        let (connection, environment) = (connection.to_string(), self.environment);
        let acquisition = self
            .reader
            .with_observed_session(culprit_core::limits::OBSERVE_TIMEOUT, move |conn, path, handle, accounting| {
                collect::acquire(conn, path, connection, environment, Instant::now(), handle, accounting)
            })
            .await?;
        let mut coverage = culprit_core::Coverage::default();
        if options.collect_shared_resources {
            coverage.shared_resource_details_unavailable_in(self.engine.label());
        }
        if options.collect_request_memory {
            coverage.request_memory_unavailable_in(self.engine.label());
        }
        Ok(SnapshotAcquisition::from_sqlite(acquisition.with_coverage(coverage)?))
    }

    async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
        if mode == ExplainMode::Analyze {
            return Err(culprit_core::EngineAccess::admitted(self.engine).refused(Ability::MeasuresRuns));
        }
        let grammar = self.engine.grammar();
        let statement = culprit_core::sql::single_statement_for_grammar(sql, grammar)?.to_string();
        self.reader
            .execute(culprit_core::limits::OBSERVE_TIMEOUT, move |conn, _| plan::explain(conn, &statement, grammar))
            .await
    }

    async fn live(&self) -> Result<LiveState> {
        Err(culprit_core::EngineAccess::admitted(self.engine).refused(Ability::Sessions))
    }

    async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        let statement = culprit_core::sql::read_only_statement_for_grammar(sql, self.engine)?.to_string();
        self.reader.execute(STATEMENT_TIMEOUT, move |conn, _| collect::run(conn, &statement, limit)).await
    }

    async fn preview(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        let statement = culprit_core::sql::read_only_statement_for_grammar(sql, self.engine)?.to_string();
        self.reader
            .execute(culprit_core::limits::PREVIEW_TIMEOUT, move |conn, _| collect::run(conn, &statement, limit))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::engine_ids;

    #[test]
    fn bundled_sqlite_comment_boundaries() {
        let connection = Connection::open_in_memory().unwrap();
        let version: String = connection.query_row("SELECT sqlite_version()", [], |row| row.get(0)).unwrap();
        let scalar = |sql| connection.query_row(sql, [], |row| row.get::<_, i64>(0));

        let nested = scalar("SELECT 1 /* a /* b */ + 1").unwrap();
        let bare_cr = scalar("SELECT 1 -- note\r + 1").unwrap();
        let crlf = scalar("SELECT 1 -- note\r\n + 1").unwrap();
        let nonempty_eof = scalar("SELECT 1 /* note").unwrap();
        let bare_opener = scalar("SELECT 1 /*");
        println!(
            "SQLite {version}: first close {nested}, bare CR {bare_cr}, CRLF {crlf}, EOF {nonempty_eof}, bare opener {bare_opener:?}"
        );
        assert_eq!((nested, bare_cr, crlf, nonempty_eof), (2, 1, 2, 1));
        assert!(bare_opener.is_err());
    }

    #[test]
    fn only_the_extended_busy_timeout_establishes_a_lock_deadline() {
        use culprit_core::error::{DatabaseCode, DatabaseFailure, FailureClass};
        use rusqlite::ffi::{
            Error as NativeError, SQLITE_BUSY, SQLITE_BUSY_TIMEOUT, SQLITE_LOCKED, SQLITE_LOCKED_SHAREDCACHE,
        };

        for (code, kind) in [
            (SQLITE_BUSY, DatabaseFailure::Contention),
            (SQLITE_LOCKED, DatabaseFailure::Contention),
            (SQLITE_LOCKED_SHAREDCACHE, DatabaseFailure::Contention),
            (SQLITE_BUSY_TIMEOUT, DatabaseFailure::Timeout),
        ] {
            let error = map_error(&rusqlite::Error::SqliteFailure(NativeError::new(code), None));
            assert_eq!(
                error.diagnostic().unwrap().class,
                Some(FailureClass::Database { kind, code: Some(DatabaseCode::Number(code.try_into().unwrap())) })
            );
        }
    }

    use culprit_core::{NewIndex, Online};

    // Expensive before its first row, but finite: a broken interrupt must fail the test without hanging runtime shutdown.
    const SLOW: &str =
        "WITH RECURSIVE c(x) AS (VALUES(0) UNION ALL SELECT x+1 FROM c WHERE x < 10000000) SELECT count(*) FROM c";

    fn query_file(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("culprit-query-{name}-{}.sqlite", std::process::id()));
        drop(Connection::open(&path).unwrap());
        path
    }

    #[tokio::test]
    async fn run_and_preview_refuse_non_reads_before_any_side_effect() {
        let path = query_file("read-only-run");
        let destination = path.with_extension("copy.sqlite");
        let attachment = path.with_extension("attached.sqlite");
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("CREATE TABLE items (id INTEGER PRIMARY KEY); INSERT INTO items VALUES (1);").unwrap();
        drop(conn);
        let original = std::fs::read(&path).unwrap();
        let provider = SqliteProvider::new(&ConnectionSpec {
            engine: Some(engine_ids::SQLITE),
            database: Some(path.to_str().unwrap().into()),
            ..Default::default()
        })
        .unwrap();
        let vacuum = format!("VACUUM INTO '{}'", destination.to_str().unwrap().replace('\'', "''"));
        let attach = format!("ATTACH DATABASE '{}' AS extra", attachment.to_str().unwrap().replace('\'', "''"));
        for statement in [
            vacuum.as_str(),
            attach.as_str(),
            "CREATE VIRTUAL TABLE search USING fts5(title)",
            "PRAGMA writable_schema = ON",
            "PRAGMA query_only = OFF",
            "UPDATE items SET id = 2",
        ] {
            for result in [provider.run(statement, 1).await, provider.preview(statement, 1).await] {
                let error = result.unwrap_err();
                assert_eq!(error.code, ErrorCode::PermissionDenied, "{statement}");
                assert_eq!(error.message, t!("engine.execution.reads_only"), "{statement}");
            }
        }
        assert!(!destination.exists());
        assert!(!attachment.exists());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn run_and_preview_accept_sqlite_reads() {
        let path = query_file("read-only-forms");
        let provider = SqliteProvider::new(&ConnectionSpec {
            database: Some(path.to_str().unwrap().into()),
            ..Default::default()
        })
        .unwrap();
        for statement in [
            "SELECT 42",
            "WITH items(id) AS (VALUES (42)) SELECT id FROM items",
            "VALUES (42)",
            "EXPLAIN QUERY PLAN SELECT 42",
            "SELECT name FROM pragma_database_list",
        ] {
            for result in [provider.run(statement, 1).await, provider.preview(statement, 1).await] {
                assert_eq!(result.unwrap().rows.len(), 1, "{statement}");
            }
        }
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn run_and_preview_allow_the_full_caller_sql_budget() {
        let path = query_file("sql-budget");
        let provider = SqliteProvider::new(&ConnectionSpec {
            database: Some(path.to_str().unwrap().into()),
            ..Default::default()
        })
        .unwrap();
        let limit = culprit_core::limits::MAX_RESULT_BYTES;
        let mut sql = format!("SELECT 42 /*{}*/", "x".repeat(limit - "SELECT 42 /**/".len()));
        assert_eq!(sql.len(), limit);
        for result in [provider.run(&sql, 1).await, provider.preview(&sql, 1).await] {
            assert_eq!(result.unwrap().rows, vec![vec![serde_json::json!(42)]]);
        }
        sql.insert(sql.len() - 2, 'x');
        assert_eq!(sql.len(), limit + 1);
        for result in [provider.run(&sql, 1).await, provider.preview(&sql, 1).await] {
            let error = result.unwrap_err();
            assert_eq!(error.code, ErrorCode::QueryFailed);
            assert!(
                culprit_core::error::local_operation_error_detail(&error)
                    .is_some_and(|text| text.contains("statement too long")),
                "{error}"
            );
        }
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn run_refuses_to_explain_a_pragma_without_changing_temp_directory() {
        use rusqlite::OptionalExtension;

        // Isolate SQLite's process-wide setting even if the boundary regresses.
        const CHILD: &str = "CULPRIT_SQLITE_EXPLAIN_PRAGMA_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "tests::run_refuses_to_explain_a_pragma_without_changing_temp_directory"])
                .env(CHILD, "1")
                .output()
                .unwrap();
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
        let path = query_file("explain-pragma");
        let directory = path.parent().unwrap().to_str().unwrap().replace('\'', "''");
        let provider = SqliteProvider::new(&ConnectionSpec {
            database: Some(path.to_str().unwrap().into()),
            ..Default::default()
        })
        .unwrap();
        let before = temp_directory();
        let result = provider.run(&format!("EXPLAIN PRAGMA temp_store_directory = '{directory}'"), 1).await;
        let after = temp_directory();
        std::fs::remove_file(path).unwrap();
        assert_eq!(before, after);
        let error = result.unwrap_err();
        assert_eq!(error.code, ErrorCode::PermissionDenied);
        assert_eq!(error.message, t!("engine.execution.reads_only"));
    }

    #[tokio::test]
    async fn a_requested_shared_profile_is_explicitly_unsupported_while_file_evidence_stays_readable() {
        let path = query_file("shared-profile");
        let connection = Connection::open(&path).unwrap();
        connection.execute_batch("CREATE TABLE profile_fixture(id INTEGER PRIMARY KEY,value TEXT);INSERT INTO profile_fixture(value) VALUES('owned fixture');").unwrap();
        drop(connection);
        let original = std::fs::read(&path).unwrap();
        let provider = SqliteProvider::new(&ConnectionSpec {
            engine: Some(engine_ids::SQLITE),
            database: Some(path.to_str().unwrap().into()),
            ..Default::default()
        })
        .unwrap();
        let ordinary = provider
            .acquire("file", &SnapshotOptions::default())
            .await
            .and_then(|input| input.compose(provider.engine(), &culprit_portable_roster::builtin_roster()))
            .unwrap();
        assert!(
            ordinary.sources.iter().all(|source| source.source != culprit_core::source_id::SHARED_RESOURCE_DETAILS)
        );
        let options =
            SnapshotOptions { collect_shared_resources: true, collect_request_memory: true, ..Default::default() };
        let requested = provider
            .acquire("file", &options)
            .await
            .and_then(|input| input.compose(provider.engine(), &culprit_portable_roster::builtin_roster()))
            .unwrap();
        let outcome = requested
            .sources
            .iter()
            .find(|source| source.source == culprit_core::source_id::SHARED_RESOURCE_DETAILS)
            .unwrap();
        assert_eq!(outcome.state, culprit_core::SourceState::Unavailable);
        assert!(outcome.reason.as_ref().and_then(culprit_core::LocalizedText::source).is_some());
        let outcome = requested
            .sources
            .iter()
            .find(|source| source.source == culprit_core::source_id::CURRENT_REQUEST_MEMORY)
            .unwrap();
        assert_eq!(outcome.state, culprit_core::SourceState::Unavailable);
        assert!(outcome.reason.as_ref().and_then(culprit_core::LocalizedText::source).is_some());
        assert!(requested.tables.iter().any(|table| table.name == "profile_fixture"));
        assert_eq!(ordinary.tables.len(), requested.tables.len());
        assert!(requested.pressure.is_none() && requested.resources.is_empty());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert_eq!(provider.source_shutdown(), culprit_core::telemetry::SourceShutdown::Quiescent);
        drop(provider);
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn execution_deadlines_interrupt_work_before_the_first_result_row() {
        let path = query_file("deadline");
        let result = interactive(path.clone(), Duration::from_millis(10), |conn| collect::run(conn, SLOW, 1));
        let error = tokio::time::timeout(Duration::from_secs(2), result).await.unwrap().unwrap_err();
        assert_eq!(error.code, ErrorCode::Timeout);
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn dropping_a_caller_stops_its_blocking_query() {
        let path = query_file("cancellation");
        let (started, ready) = tokio::sync::oneshot::channel();
        let (finished, stopped) = tokio::sync::oneshot::channel();
        let query = tokio::spawn(interactive(path.clone(), STATEMENT_TIMEOUT, move |conn| {
            let _ = started.send(());
            let result = collect::run(conn, SLOW, 1);
            let _ = finished.send(result.as_ref().err().map(|e| e.code));
            result
        }));
        ready.await.unwrap();
        query.abort();
        let _ = query.await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), stopped).await.unwrap().unwrap(),
            Some(ErrorCode::Timeout)
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn file_identity_uses_the_canonical_path_and_detects_replacements() {
        let unique = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("culprit-sqlite-identity-{}-{unique}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("shop.sqlite");
        let read = |path: &std::path::Path| {
            let mut conn = open(path).unwrap();
            collect::snapshot(&mut conn, path, "shop", culprit_core::Environment::Local, Instant::now()).unwrap()
        };
        drop(Connection::open(&path).unwrap());
        let first = read(&path);
        let alias = read(&dir.join(".").join("shop.sqlite"));
        assert!(first.identity.is_some());
        assert!(first.same_database(&alias));
        #[cfg(unix)]
        {
            let link = dir.join("alias.sqlite");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(first.same_database(&read(&link)));
        }
        let other = dir.join("other.sqlite");
        drop(Connection::open(&other).unwrap());
        assert!(!first.same_database(&read(&other)));
        // Keep the old inode alive so the new file cannot reuse it.
        std::fs::rename(&path, dir.join("original.sqlite")).unwrap();
        drop(Connection::open(&path).unwrap());
        let replacement = read(&path);
        assert!(!first.same_database(&replacement));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn collection_outcomes_distinguish_empty_catalog_and_inapplicable_wal() {
        let mut conn = Connection::open_in_memory().unwrap();
        let read = |conn: &mut Connection| {
            collect::snapshot(
                conn,
                std::path::Path::new("example.sqlite"),
                "example",
                culprit_core::Environment::Local,
                Instant::now(),
            )
            .unwrap()
        };
        let empty = read(&mut conn);
        assert_eq!(empty.source_outcome("catalog").unwrap().state, culprit_core::SourceState::Empty);
        assert_eq!(empty.source_outcome("wal_file").unwrap().state, culprit_core::SourceState::NotApplicable);
        conn.execute_batch(
            "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT); CREATE INDEX items_name ON items(name);",
        )
        .unwrap();
        let populated = read(&mut conn);
        assert_eq!(populated.source_outcome("catalog").unwrap().state, culprit_core::SourceState::Collected);
        assert!(populated.tables.iter().any(|t| t.name == "items"));
        assert!(populated.indexes.iter().any(|i| i.name == "items_name"));
        assert!(populated.source_problem(&["catalog"]).is_none());
    }

    #[test]
    fn an_unreadable_statistics_source_locks_only_its_capability() {
        use rusqlite::hooks::{AuthAction, Authorization};
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE items (name TEXT); CREATE INDEX items_name ON items(name); ANALYZE;").unwrap();
        conn.authorizer(Some(|context: rusqlite::hooks::AuthContext<'_>| {
            if matches!(context.action, AuthAction::Read { table_name: "sqlite_stat1", .. }) {
                Authorization::Deny
            } else {
                Authorization::Allow
            }
        }))
        .unwrap();
        let snapshot = collect::snapshot(
            &mut conn,
            std::path::Path::new("example.sqlite"),
            "example",
            culprit_core::Environment::Local,
            Instant::now(),
        )
        .unwrap();
        assert_eq!(snapshot.source_outcome("statistics").unwrap().state, culprit_core::SourceState::Unavailable);
        assert!(!snapshot.server.has(culprit_core::Capability::Statistics));
        assert!(snapshot.server.has(culprit_core::Capability::TableStats));
        assert!(snapshot.tables.iter().any(|t| t.name == "items"));
        assert!(snapshot.server.missing.iter().any(|m| m.capability == culprit_core::Capability::Statistics));
    }

    #[test]
    fn statistics_coverage_distinguishes_absent_empty_and_populated_tables() {
        use culprit_core::SourceState;

        let mut conn = Connection::open_in_memory().unwrap();
        for (sql, state) in [
            ("CREATE TABLE items (id INTEGER PRIMARY KEY);", SourceState::NotApplicable),
            ("ANALYZE;", SourceState::Empty),
            ("INSERT INTO items VALUES (1); ANALYZE;", SourceState::Collected),
        ] {
            conn.execute_batch(sql).unwrap();
            let snapshot = collect::snapshot(
                &mut conn,
                std::path::Path::new("example.sqlite"),
                "example",
                culprit_core::Environment::Local,
                Instant::now(),
            )
            .unwrap();
            assert_eq!(snapshot.source_outcome(culprit_core::source_id::STATISTICS).unwrap().state, state, "{sql}");
        }
    }

    #[test]
    fn a_statistics_row_read_failure_keeps_the_rest_of_the_scan() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE items (name TEXT); CREATE INDEX items_name ON items(name);
             INSERT INTO items VALUES ('example'); ANALYZE; UPDATE sqlite_stat1 SET stat = NULL;",
        )
        .unwrap();
        let snapshot = collect::snapshot(
            &mut conn,
            std::path::Path::new("example.sqlite"),
            "example",
            culprit_core::Environment::Local,
            Instant::now(),
        )
        .unwrap();
        let source = culprit_core::source_id::STATISTICS;
        assert_eq!(snapshot.source_outcome(source).unwrap().state, culprit_core::SourceState::Unavailable);
        assert!(snapshot.notes.iter().any(|note| note.collector == source));
        assert!(!snapshot.server.has(culprit_core::Capability::Statistics));
        assert!(snapshot.server.has(culprit_core::Capability::TableStats));
        assert_eq!(snapshot.tables[0].rows, Some(1.0));
        assert_eq!(snapshot.indexes[0].has_statistics, None);
    }

    #[test]
    fn unknown_page_dimensions_skip_dbstat_and_keep_planner_estimates() {
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
        for denied in ["page_count", "page_size"] {
            let mut conn = Connection::open_in_memory().unwrap();
            conn.execute_batch("CREATE TABLE items (name TEXT); INSERT INTO items VALUES ('example'); ANALYZE;")
                .unwrap();
            conn.authorizer(Some(move |context: AuthContext<'_>| {
                if matches!(context.action, AuthAction::Pragma { pragma_name, .. } if pragma_name == denied) {
                    Authorization::Deny
                } else {
                    Authorization::Allow
                }
            }))
            .unwrap();
            let snapshot = collect::snapshot(
                &mut conn,
                std::path::Path::new("example.sqlite"),
                "example",
                culprit_core::Environment::Local,
                Instant::now(),
            )
            .unwrap();
            let source = culprit_core::source_id::SIZES;
            assert_eq!(snapshot.source_outcome(source).unwrap().state, culprit_core::SourceState::Unavailable);
            assert!(snapshot.notes.iter().any(|note| note.collector == source
                && note.message.text().contains(&t!("provider.sqlite.sizes.file_size_unknown"))));
            assert_eq!(snapshot.server.database_size_bytes, None);
            assert_eq!(snapshot.tables[0].data_bytes, None);
            assert_eq!(snapshot.tables[0].rows, Some(1.0));
        }
    }

    #[test]
    fn a_failed_trigger_read_marks_catalog_coverage_partial() {
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE items (id INTEGER PRIMARY KEY);
             CREATE TRIGGER items_insert AFTER INSERT ON items BEGIN SELECT 1; END;",
        )
        .unwrap();
        let mut schema_read = false;
        conn.authorizer(Some(move |context: AuthContext<'_>| {
            if matches!(
                context.action,
                AuthAction::Read { table_name: "sqlite_master" | "sqlite_schema", column_name: "tbl_name" }
            ) {
                if schema_read {
                    return Authorization::Deny;
                }
                schema_read = true;
            }
            Authorization::Allow
        }))
        .unwrap();
        let snapshot = collect::snapshot(
            &mut conn,
            std::path::Path::new("example.sqlite"),
            "example",
            culprit_core::Environment::Local,
            Instant::now(),
        )
        .unwrap();
        let source = culprit_core::source_id::CATALOG;
        assert_eq!(snapshot.source_outcome(source).unwrap().state, culprit_core::SourceState::Partial);
        assert!(snapshot.notes.iter().any(|note| note.collector == source));
        assert!(!snapshot.server.has(culprit_core::Capability::TableStats));
        assert!(snapshot.tables.iter().any(|table| table.name == "items"));
    }

    #[test]
    fn index_fixes_execute_in_main_and_attached_schemas() {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap();
        let conn = Connection::open_in_memory().unwrap();
        let dialect = roster.require(&engine_ids::SQLITE).unwrap().spec().dialect();
        let attached = "audit.\"logs";
        conn.execute_batch(&format!("ATTACH ':memory:' AS {};", dialect.quote(attached))).unwrap();
        let table = "or.\"ders";
        let column = "customer.\"id";
        let keys = vec![format!("{column} DESC")];
        let filter = format!("{} IS NOT NULL", dialect.quote(column));
        for schema in ["main", attached] {
            conn.execute_batch(&format!(
                "CREATE TABLE {} ({} INTEGER);",
                dialect.qualified(&[schema, table]),
                dialect.quote(column)
            ))
            .unwrap();
        }
        // Main, attached, and unqualified targets all use SQLite's grammar. Dots and quotes inside identifiers must
        // survive the move of the schema from the table to the index, as must unique, descending and partial keys.
        for (schema, qualified, name) in
            [("main", true, "ix.\"main"), (attached, true, "ix.\"attached"), ("main", false, "ix.\"unqualified")]
        {
            let target = if qualified { dialect.qualified(&[schema, table]) } else { dialect.quote(table) };
            let sql = dialect
                .create_index(&NewIndex {
                    target: &target,
                    unique: true,
                    name,
                    keys: &keys,
                    include: &[],
                    filter: Some(&filter),
                    online: Online::No,
                })
                .unwrap();
            conn.execute_batch(&sql).unwrap_or_else(|error| panic!("{sql}\n{error}"));
            let found: (String, bool) = conn
                .query_row(
                    &format!(
                        "SELECT tbl_name, sql LIKE 'CREATE UNIQUE INDEX%WHERE%' FROM {}.sqlite_schema WHERE name = ?",
                        dialect.quote(schema)
                    ),
                    [name],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(found, (table.to_string(), true), "{sql}");
            let descending: bool = conn
                .query_row(
                    &format!("PRAGMA {}.index_xinfo({});", dialect.quote(schema), dialect.quote(name)),
                    [],
                    |row| row.get(3),
                )
                .unwrap();
            assert!(descending, "{sql}");
        }
    }
}
