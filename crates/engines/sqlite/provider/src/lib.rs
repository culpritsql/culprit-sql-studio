//! SQLite provider. A SQLite database is a file, not a server: Culprit opens it read-only and reads its schema,
//! settings and plans. SQLite keeps no statement statistics, sessions or waits, so those parts of a snapshot are
//! missing capabilities with the reason, never zeros. See `docs/providers/sqlite.md`.

mod capture;
mod collect;
mod execution;
mod file;
#[cfg(test)]
mod interactive_tests;
#[cfg(test)]
#[path = "../../../../../tests/support/interruptions.rs"]
mod interruptions;
mod lost_read;
mod native;
mod plan;
mod read;
pub use lost_read::check as lost_read;
pub use read::{FileReadObservation, FileReadObserver};
pub mod sources;
pub use capture::CaptureReader;
#[cfg(test)]
mod words;

use culprit_sqlite_knowledge::ID;
#[cfg(test)]
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use culprit_model::{
    Ability, Error, ErrorCode, Result, ServerInfo,
    interactive::{ExplainMode, ResultSet},
    limits,
    plan::PortablePlan,
    snapshot_options::SnapshotOptions,
    t,
};
use culprit_protocol::{SourceShutdown, connection::ConnectionSpec};
use culprit_sqlite_knowledge::scan::SqliteAcquisition;
#[cfg(test)]
use rusqlite::Connection;

/// Identity of this crate's collector and native-plan parser, including a build revision when supplied.
pub fn component_version() -> culprit_model::ComponentVersion {
    culprit_model::ComponentVersion::package(
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION"),
        option_env!("CULPRIT_BUILD_REVISION").or(option_env!("GITHUB_SHA")),
    )
}

static DRIVER: culprit_read::DriverProfile = culprit_read::DriverProfile::new(&culprit_sqlite_portable::PROFILE);

pub struct SqliteProvider {
    environment: culprit_model::Environment,
    reader: read::FileReader,
    engine: culprit_model::Engine,
}

impl SqliteProvider {
    pub fn new(spec: &ConnectionSpec) -> Result<Self> {
        Self::new_in(spec, DRIVER.owner(), None)
    }

    pub fn new_in(
        spec: &ConnectionSpec,
        engine: culprit_model::Engine,
        observer: Option<Arc<dyn FileReadObserver>>,
    ) -> Result<Self> {
        if engine.id() != ID || spec.engine.as_ref().is_some_and(|id| id != &ID) {
            return Err(culprit_model::EngineRefusal::InvalidSource.into());
        }
        culprit_protocol::connection::validate_declared_options(engine.spec(), spec)?;
        if spec.ssh.is_some() || spec.transport.is_some() {
            return Err(Error::new(ErrorCode::Unsupported, t!("provider.sqlite.open.no_ssh")));
        }
        let path = spec
            .database
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .ok_or_else(|| Error::invalid(t!("provider.sqlite.open.path_required")))?;
        let path = culprit_protocol::connection::expand_home(path);
        Ok(SqliteProvider {
            reader: read::FileReader::with_observer(path, engine.grammar(), observer),
            environment: spec.environment,
            engine,
        })
    }
}

#[cfg(test)]
fn open(path: &std::path::Path) -> Result<Connection> {
    let conn = read::open(path, &culprit_read::ReadFence::default().start_work()?)?;
    conn.busy_timeout(Duration::from_secs(2)).map_err(|e| map_error(&e))?;
    conn.execute_batch(&read::SESSION_SETUP.join(";")).map_err(|e| map_error(&e))?;
    Ok(conn)
}

pub(crate) fn map_error(error: &rusqlite::Error) -> Error {
    use culprit_model::error::DatabaseFailure as Class;
    use rusqlite::ErrorCode as Native;
    let (business_code, class) = match error.sqlite_error_code() {
        Some(Native::OperationInterrupted) => (ErrorCode::Timeout, Class::Cancelled),
        Some(Native::DatabaseBusy)
            if error
                .sqlite_error()
                .is_some_and(|error| error.extended_code.get() == rusqlite::ffi::SQLITE_BUSY_TIMEOUT) =>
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
        .and_then(|code| u32::try_from(code.extended_code.get()).ok())
        .map(culprit_model::error::DatabaseCode::Number);
    let classified = Error::database(business_code, class, code).attach_native_detail(error.to_string());
    match class {
        Class::Cancelled => classified.with_hint(culprit_model::message!("provider.sqlite.error.interrupted.hint")),
        Class::Timeout | Class::Contention => {
            classified.with_hint(culprit_model::message!("provider.sqlite.error.busy.hint"))
        }
        Class::Permission => classified.with_hint(culprit_model::message!("provider.sqlite.error.read_only.hint")),
        _ => classified,
    }
}

/// The blocking task running SQLite's calls ended without an answer.
pub(crate) fn task_stopped() -> Error {
    Error::internal(culprit_model::message!("provider.sqlite.error.task_stopped"))
}

/// The pool of statement workers is closed.
pub(crate) fn execution_unavailable() -> Error {
    Error::internal(t!("provider.sqlite.error.unavailable"))
}

const STATEMENT_TIMEOUT: Duration = limits::QUERY_TIMEOUT;
#[cfg(test)]
async fn interactive<T: Send + 'static>(
    path: PathBuf,
    budget: Duration,
    operation: impl FnOnce(&Connection) -> Result<T> + Send + 'static,
) -> Result<T> {
    read::FileReader::new(path).execute(budget, move |conn, _| operation(conn)).await
}

impl SqliteProvider {
    pub fn capture_reader(
        &self,
        read: &'static culprit_sqlite_knowledge::reads::Read,
        budget: &culprit_protocol::CollectionBudget,
    ) -> Result<CaptureReader> {
        CaptureReader::new(self.reader.clone(), read, budget)
    }

    pub fn engine(&self) -> culprit_model::Engine {
        self.engine
    }

    pub fn source_shutdown(&self) -> SourceShutdown {
        self.reader.shutdown()
    }

    pub fn journal_reads(&self, journal: Arc<dyn culprit_protocol::lost_read::SessionJournal>) {
        self.reader.journal_reads(journal);
    }

    pub async fn probe(&self) -> Result<ServerInfo> {
        self.reader.execute(limits::OBSERVE_TIMEOUT, |conn, path| Ok(collect::probe(conn, path))).await
    }

    pub async fn acquire(&self, connection: &str, options: &SnapshotOptions) -> Result<SqliteAcquisition> {
        options.require_default_workload_population()?;
        let (connection, environment) = (connection.to_string(), self.environment);
        let acquisition = self
            .reader
            .with_observed_session(limits::OBSERVE_TIMEOUT, move |conn, path, handle, accounting| {
                collect::acquire(conn, path, connection, environment, Instant::now(), handle, accounting)
            })
            .await?;
        acquisition.with_request(options, self.engine.label())
    }

    pub async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<PortablePlan> {
        if mode == ExplainMode::Analyze {
            return Err(self.engine.refused(Ability::MeasuresRuns));
        }
        let grammar = self.engine.grammar();
        let statement = culprit_model::sql::single_statement_for_grammar(sql, grammar)?.to_string();
        self.reader.for_a_person(limits::OBSERVE_TIMEOUT, move |conn| plan::explain(conn, &statement, grammar)).await
    }

    pub async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        let statement = culprit_model::sql::read_only_statement_for_grammar(sql, self.engine)?.to_string();
        self.reader.for_a_person(STATEMENT_TIMEOUT, move |conn| collect::run(conn, &statement, limit)).await
    }

    pub async fn preview(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        let statement = culprit_model::sql::read_only_statement_for_grammar(sql, self.engine)?.to_string();
        self.reader.for_a_person(limits::PREVIEW_TIMEOUT, move |conn| collect::run(conn, &statement, limit)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        use culprit_model::error::{DatabaseCode, DatabaseFailure, FailureClass};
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

    use culprit_model::{AdviceDisclosure, AdviceIndexKeys, AdviceRelation, NewIndexSpec, Online};

    // Expensive before its first row, but finite: a broken interrupt must fail the test without hanging runtime shutdown.
    const SLOW: &str =
        "WITH RECURSIVE c(x) AS (VALUES(0) UNION ALL SELECT x+1 FROM c WHERE x < 10000000) SELECT count(*) FROM c";

    fn query_file(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("culprit-query-{name}-{}.sqlite", std::process::id()));
        drop(Connection::open(&path).unwrap());
        path
    }

    #[tokio::test]
    async fn a_selected_capture_cannot_reopen_the_file_after_completion_or_failure() {
        use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
        use culprit_sqlite_knowledge::reads::FileDataset;

        use culprit_read::NativePagedCapture;

        let path = query_file("selected-once");
        for max_queries in [1, CollectionBudget::default().max_queries] {
            let budget = CollectionBudget { max_queries, ..CollectionBudget::default() };
            let mut reader =
                CaptureReader::new(read::FileReader::new(path.clone()), FileDataset::Tables.read(), &budget).unwrap();
            let first = reader.describe().await;
            if max_queries == 1 {
                let error = first.err().expect("query budget exhausted");
                assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit);
                assert!(reader.begin().await.is_err());
            } else {
                let header = first.unwrap();
                assert_eq!(header.read.dataset, FileDataset::Tables);
                reader.begin().await.unwrap();
                assert!(reader.next_batch().await.unwrap().complete);
                let receipt = reader.recheck().await.unwrap();
                assert!(receipt.unchanged);
                assert_eq!(receipt.scopes[0].source(), header.read.source);
                assert!(reader.recheck().await.is_err());
            }
            let charged = reader.query_count();
            let error = reader.describe().await.err().expect("selected read reused");
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
            assert_eq!(reader.query_count(), charged);
            assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        }
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn a_drained_file_capture_cannot_certify_a_replacement_at_the_original_path() {
        use culprit_protocol::{CollectionBudget, SourceShutdown};
        use culprit_read::NativePagedCapture;
        use culprit_sqlite_knowledge::reads::FileDataset;

        let path = query_file("selected-replaced");
        let original = path.with_extension("original");
        let mut reader = CaptureReader::new(
            read::FileReader::new(path.clone()),
            FileDataset::Settings.read(),
            &CollectionBudget::default(),
        )
        .unwrap();
        reader.describe().await.unwrap();
        reader.begin().await.unwrap();
        let batch = reader.next_batch().await.unwrap();
        assert!(batch.complete);
        assert!(!batch.rows.is_empty());
        std::fs::rename(&path, &original).unwrap();
        drop(Connection::open(&path).unwrap());
        assert!(!reader.recheck().await.unwrap().unchanged);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        assert!(reader.describe().await.is_err());
        std::fs::remove_file(original).unwrap();
        std::fs::remove_file(path).unwrap();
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
            engine: Some(ID),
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

    fn read_statement_of_size(bytes: usize) -> String {
        let sql = format!("SELECT 42 /*{}*/", "x".repeat(bytes - "SELECT 42 /**/".len()));
        assert_eq!(sql.len(), bytes);
        sql
    }

    #[tokio::test]
    async fn run_and_preview_allow_the_full_caller_sql_budget() {
        use culprit_model::error_detail::{LexError, StatementProblem};
        use culprit_model::sql::lexer::MAX_SQL_BYTES;
        let path = query_file("sql-budget");
        let provider = SqliteProvider::new(&ConnectionSpec {
            database: Some(path.to_str().unwrap().into()),
            ..Default::default()
        })
        .unwrap();
        let sql = read_statement_of_size(MAX_SQL_BYTES);
        for result in [provider.run(&sql, 1).await, provider.preview(&sql, 1).await] {
            assert_eq!(result.unwrap().rows, vec![vec![serde_json::json!(42)]]);
        }
        let sql = read_statement_of_size(MAX_SQL_BYTES + 1);
        for result in [provider.run(&sql, 1).await, provider.preview(&sql, 1).await] {
            let error = result.unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidInput);
            assert!(matches!(
                error.detail,
                Some(culprit_model::ErrorDetail::Statement(StatementProblem::Lexical(LexError::InputTooLarge)))
            ));
        }
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn native_statement_prefix_does_not_consume_the_sqlite_driver_budget() {
        let path = query_file("native-sql-budget");
        let provider = SqliteProvider::new(&ConnectionSpec {
            database: Some(path.to_str().unwrap().into()),
            ..Default::default()
        })
        .unwrap();
        let execute = |bytes| {
            let sql = read_statement_of_size(bytes);
            provider.reader.execute(STATEMENT_TIMEOUT, move |conn, _| collect::run(conn, &sql, 1))
        };
        let limit = limits::MAX_RESULT_BYTES;
        assert_eq!(execute(limit).await.unwrap().rows, vec![vec![serde_json::json!(42)]]);
        let error = execute(limit + 1).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::QueryFailed);
        assert!(
            culprit_model::error::local_operation_error_detail(&error)
                .is_some_and(|text| text.contains("statement too long")),
            "{error}"
        );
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
        let reader = read::FileReader::new(path.clone());
        let abandoned = reader.clone();
        let query = tokio::spawn(async move {
            let slow = move |conn: &mut Connection, _: &std::path::Path| {
                let _ = started.send(());
                let result = collect::run(conn, SLOW, 1);
                let _ = finished.send(result.as_ref().err().map(|e| e.code));
                result
            };
            abandoned.execute(STATEMENT_TIMEOUT, slow).await
        });
        ready.await.unwrap();
        query.abort();
        let _ = query.await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), stopped).await.unwrap().unwrap(),
            Some(ErrorCode::Timeout)
        );
        // The query tells its end before its connection closes, and Windows keeps a file that is open. The next read gets
        // its turn after the close, and is then refused.
        assert!(reader.execute(Duration::from_secs(2), |_, _| Ok(())).await.is_err());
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
            collect::snapshot(&mut conn, path, "shop", culprit_model::Environment::Local, Instant::now()).unwrap()
        };
        drop(Connection::open(&path).unwrap());
        let first = read(&path);
        let alias = read(&dir.join(".").join("shop.sqlite"));
        let first = first.fields().identity.as_ref().unwrap();
        assert!(first.comparison(alias.fields().identity.as_ref().unwrap()).allows_comparison());
        #[cfg(unix)]
        {
            let link = dir.join("alias.sqlite");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(first.comparison(read(&link).fields().identity.as_ref().unwrap()).allows_comparison());
        }
        let other = dir.join("other.sqlite");
        drop(Connection::open(&other).unwrap());
        assert!(!first.comparison(read(&other).fields().identity.as_ref().unwrap()).allows_comparison());
        // Keep the old inode alive so the new file cannot reuse it.
        std::fs::rename(&path, dir.join("original.sqlite")).unwrap();
        drop(Connection::open(&path).unwrap());
        let replacement = read(&path);
        assert!(!first.comparison(replacement.fields().identity.as_ref().unwrap()).allows_comparison());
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
                culprit_model::Environment::Local,
                Instant::now(),
            )
            .unwrap()
        };
        let empty = read(&mut conn);
        assert_eq!(empty.source_outcome("catalog").unwrap().state, culprit_model::SourceState::Empty);
        assert_eq!(empty.source_outcome("wal_file").unwrap().state, culprit_model::SourceState::NotApplicable);
        conn.execute_batch(
            "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT); CREATE INDEX items_name ON items(name);",
        )
        .unwrap();
        let populated = read(&mut conn);
        assert_eq!(populated.source_outcome("catalog").unwrap().state, culprit_model::SourceState::Collected);
        assert!(populated.fields().tables.iter().any(|t| t.name == "items"));
        assert!(populated.fields().indexes.iter().any(|i| i.name == "items_name"));
        assert!(culprit_model::coverage::source_problem(&populated.fields().sources, &["catalog"]).is_none());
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
            culprit_model::Environment::Local,
            Instant::now(),
        )
        .unwrap();
        assert_eq!(snapshot.source_outcome("statistics").unwrap().state, culprit_model::SourceState::Unavailable);
        assert!(!snapshot.fields().server.has(culprit_model::Capability::Statistics));
        assert!(snapshot.fields().server.has(culprit_model::Capability::TableStats));
        assert!(snapshot.fields().tables.iter().any(|t| t.name == "items"));
        assert!(snapshot.fields().server.missing.iter().any(|m| m.capability == culprit_model::Capability::Statistics));
    }

    #[test]
    fn statistics_coverage_distinguishes_absent_empty_and_populated_tables() {
        use culprit_model::SourceState;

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
                culprit_model::Environment::Local,
                Instant::now(),
            )
            .unwrap();
            assert_eq!(
                snapshot.source_outcome(culprit_sqlite_knowledge::reads::STATISTICS).unwrap().state,
                state,
                "{sql}"
            );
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
            culprit_model::Environment::Local,
            Instant::now(),
        )
        .unwrap();
        let source = culprit_sqlite_knowledge::reads::STATISTICS;
        assert_eq!(snapshot.source_outcome(source).unwrap().state, culprit_model::SourceState::Unavailable);
        assert!(snapshot.fields().notes.iter().any(|note| note.collector == source));
        assert!(!snapshot.fields().server.has(culprit_model::Capability::Statistics));
        assert!(snapshot.fields().server.has(culprit_model::Capability::TableStats));
        assert_eq!(snapshot.fields().tables[0].rows, Some(1.0));
        assert_eq!(snapshot.fields().indexes[0].has_statistics, None);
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
                culprit_model::Environment::Local,
                Instant::now(),
            )
            .unwrap();
            let source = culprit_sqlite_knowledge::reads::SIZES;
            assert_eq!(snapshot.source_outcome(source).unwrap().state, culprit_model::SourceState::Unavailable);
            assert!(snapshot.fields().notes.iter().any(|note| note.collector == source
                && note.message.text().contains(&t!("provider.sqlite.sizes.file_size_unknown"))));
            assert_eq!(snapshot.fields().server.database_size_bytes, None);
            assert_eq!(snapshot.fields().tables[0].data_bytes, None);
            assert_eq!(snapshot.fields().tables[0].rows, Some(1.0));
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
            culprit_model::Environment::Local,
            Instant::now(),
        )
        .unwrap();
        let source = culprit_sqlite_knowledge::reads::CATALOG;
        assert_eq!(snapshot.source_outcome(source).unwrap().state, culprit_model::SourceState::Partial);
        let mut refused = snapshot.fields().closed.iter().flat_map(|closed| &closed.sources);
        assert!(refused.any(|refused| refused.source.as_str() == source), "the report names what was refused");
        assert!(!snapshot.fields().server.has(culprit_model::Capability::TableStats));
        assert!(snapshot.fields().tables.iter().any(|table| table.name == "items"));
    }

    #[test]
    fn index_fixes_execute_in_main_and_attached_schemas() {
        let roster = DRIVER.roster();
        let conn = Connection::open_in_memory().unwrap();
        let spec = roster.require(&ID).unwrap().spec();
        let dialect = spec.dialect();
        let attached = "audit.\"logs";
        conn.execute_batch(&format!("ATTACH ':memory:' AS {};", dialect.quote(attached).unwrap())).unwrap();
        let table = "or.\"ders";
        let column = "customer.\"id";
        let keys = vec![format!("{column} DESC")];
        let filter = format!("{} IS NOT NULL", dialect.quote(column).unwrap());
        for schema in ["main", attached] {
            conn.execute_batch(&format!(
                "CREATE TABLE {} ({} INTEGER);",
                dialect.qualified(&[schema, table]).unwrap(),
                dialect.quote(column).unwrap()
            ))
            .unwrap();
        }
        // Main, attached, and unqualified targets all use SQLite's grammar. Dots and quotes inside identifiers must
        // survive the move of the schema from the table to the index, as must unique, descending and partial keys.
        for (schema, qualified, name) in
            [("main", true, "ix.\"main"), (attached, true, "ix.\"attached"), ("main", false, "ix.\"unqualified")]
        {
            let target =
                if qualified { AdviceRelation::Qualified { schema, table } } else { AdviceRelation::Table(table) };
            let sql = dialect
                .create_index_advice(&NewIndexSpec {
                    target,
                    unique: true,
                    name,
                    keys: AdviceIndexKeys::Catalog(&keys),
                    include: &[],
                    filter: Some(&filter),
                    online: Online::No,
                    parts: &[],
                })
                .unwrap()
                .render(AdviceDisclosure::Granted, dialect, spec.grammar())
                .unwrap();
            conn.execute_batch(&sql).unwrap_or_else(|error| panic!("{sql}\n{error}"));
            let found: (String, bool) = conn
                .query_row(
                    &format!(
                        "SELECT tbl_name, sql LIKE 'CREATE UNIQUE INDEX%WHERE%' FROM {}.sqlite_schema WHERE name = ?",
                        dialect.quote(schema).unwrap()
                    ),
                    [name],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(found, (table.to_string(), true), "{sql}");
            let descending: bool = conn
                .query_row(
                    &format!(
                        "PRAGMA {}.index_xinfo({});",
                        dialect.quote(schema).unwrap(),
                        dialect.quote(name).unwrap()
                    ),
                    [],
                    |row| row.get(3),
                )
                .unwrap();
            assert!(descending, "{sql}");
        }
    }

    #[test]
    fn open_refuses_undeclared_options_without_echoing_values() {
        for (key, canary) in
            [("sslmode", "CANARY_SQLITE_SSL"), ("cipher", "CANARY_SQLITE_CIPHER"), ("key", "CANARY_SQLITE_SECRET_KEY")]
        {
            let mut spec = ConnectionSpec {
                engine: Some(ID),
                database: Some("/tmp/culprit-r43b-h10.sqlite3".into()),
                auth: culprit_model::AuthKind::NONE,
                ..Default::default()
            };
            spec.options.insert(key.into(), canary.into());
            let err = SqliteProvider::new(&spec)
                .err()
                .unwrap_or_else(|| panic!("SqliteProvider::new must refuse undeclared `{key}`"));
            assert_eq!(err.code, ErrorCode::InvalidInput, "{key}");
            let serialized = serde_json::to_string(&err).unwrap();
            assert!(serialized.contains(key), "{key}: must name key: {serialized}");
            assert!(!serialized.contains(canary), "{key}: must not echo value: {serialized}");
        }
    }
}
