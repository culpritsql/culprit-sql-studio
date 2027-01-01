//! Drive the declared scan over a bounded read-only SQLite connection.

use std::{
    path::Path,
    time::{Duration, Instant},
};

use culprit_model::{Counter, snapshot::Environment};
use culprit_model::{Result, ServerInfo, format, interactive::ResultSet, t};
use culprit_protocol::CollectionBudget;
use culprit_sqlite_knowledge::{
    reads::READS,
    scan::{self, ScanSession, SqliteAcquisition},
    session::{FileSession, NativeRow, Session},
};
use rusqlite::{Connection, types::ValueRef};

use crate::{
    file::FileIdentity,
    map_error,
    native::{self, CatalogReader},
    read::{FileAccounting, STATEMENT_PREFIX},
};

#[cfg(test)]
pub(super) fn snapshot(
    conn: &mut Connection,
    path: &Path,
    connection: &str,
    environment: Environment,
    started: Instant,
) -> Result<culprit_model::SnapshotBase> {
    let guard = culprit_model::limits::OperationGuard::new(culprit_model::limits::OBSERVE_TIMEOUT)?;
    let result = acquire(conn, path, connection.into(), environment, started, guard.handle(), scan_accounting());
    conn.progress_handler(0, None::<fn() -> bool>).map_err(|error| map_error(&error))?;
    Ok(result?.into_parts().0)
}

#[cfg(test)]
fn scan_accounting() -> FileAccounting {
    FileAccounting::new(CollectionBudget::upper_limits().max_queries)
}

fn database_name(path: &Path) -> String {
    path.file_name().map_or_else(|| path.display().to_string(), |name| name.to_string_lossy().into_owned())
}

pub(crate) fn probe(conn: &Connection, path: &Path) -> ServerInfo {
    let budget = CollectionBudget::upper_limits();
    let mut session = CatalogReader::new(conn, &budget, FileAccounting::new(budget.max_queries));
    scan::probe(&mut session, database_name(path))
}

pub(crate) fn acquire(
    conn: &mut Connection,
    path: &Path,
    connection: String,
    environment: Environment,
    started: Instant,
    operation: culprit_model::limits::OperationHandle,
    accounting: FileAccounting,
) -> Result<SqliteAcquisition> {
    let file = conn.path().filter(|path| !path.is_empty()).map(|_| FileIdentity::read(path)).transpose()?;
    if let Some(file) = &file {
        file.bound_to(conn, path)?;
    }
    let budget = CollectionBudget::upper_limits();
    let mut reader = CatalogReader::with_connection(&mut *conn, &budget, accounting);
    let progress = operation.clone();
    reader.monitor_progress(move || progress.stopped()).map_err(|error| map_error(&error))?;
    let mut session = ScanFileSession { reader, path, operation, whole_file_left: Duration::ZERO };
    let acquisition = scan::acquire(
        &mut session,
        READS,
        database_name(path),
        file.as_ref().map(|file| file.database.clone()),
        connection,
        environment,
    )?;
    if let Some(file) = file {
        file.bound_to(conn, path)?;
    }
    acquisition.with_elapsed_ms(started.elapsed().as_secs_f64() * 1000.0)
}

struct ScanFileSession<'a> {
    reader: CatalogReader<'a, &'a mut Connection>,
    path: &'a Path,
    operation: culprit_model::limits::OperationHandle,
    whole_file_left: Duration,
}

impl Session for ScanFileSession<'_> {
    fn query(&mut self, sql: &str, parameters: &[&str]) -> Result<Vec<NativeRow>> {
        self.reader.query(sql, rusqlite::params_from_iter(parameters.iter().copied()))
    }
}

impl ScanSession for ScanFileSession<'_> {
    fn allow_whole_file(&mut self, budget_ms: u32) {
        self.whole_file_left = Duration::from_millis(budget_ms.into());
    }

    fn read_whole_file(&mut self, sql: &str, parameters: &[&str]) -> Result<Vec<NativeRow>> {
        let started = Instant::now();
        let left = self.whole_file_left;
        let handle = self.operation.clone();
        self.reader
            .monitor_progress(move || handle.stopped() || started.elapsed() >= left)
            .map_err(|error| map_error(&error))?;
        let read = self.query(sql, parameters);
        self.whole_file_left = left.saturating_sub(started.elapsed());
        let handle = self.operation.clone();
        self.reader.monitor_progress(move || handle.stopped()).map_err(|error| map_error(&error))?;
        read
    }
}

impl FileSession for ScanFileSession<'_> {
    fn wal_bytes(&self) -> Result<Counter> {
        native::wal_bytes(self.path).map(Counter::new)
    }
}

/// A blob in a result, by its size.
pub(crate) fn blob(len: usize) -> String {
    t!("provider.sqlite.result.blob", n = len, count = format::digits(len.to_string()))
}

#[cfg(test)]
mod recorded_reason_tests {
    use super::*;

    #[test]
    fn interrupted_reads_are_typed_and_other_details_are_private() {
        let interrupted =
            rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_INTERRUPT), None);
        let native = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_ERROR),
            Some("MixedCaseObject".into()),
        );
        let recorded = crate::map_error(&interrupted).message_source();
        let stopped = scan::whole_file_stopped(&map_error(&native));
        for language in ["en", "fr", "de", "es"] {
            culprit_model::i18n::scope(language, || {
                assert!(recorded.render().contains("9"));
                assert!(!stopped.render().contains("MixedCaseObject"));
            });
        }
    }
}

/// A statement's rows, up to `limit`, on the read-only connection.
pub fn run(conn: &Connection, sql: &str, limit: usize) -> Result<ResultSet> {
    let started = Instant::now();
    let mut stmt = conn.prepare(&format!("{STATEMENT_PREFIX}{sql}")).map_err(|e| map_error(&e))?;
    let columns: Vec<String> = stmt.column_names().map(str::to_string).collect();
    let mut rows = stmt.query([]).map_err(|e| map_error(&e))?;
    let mut out = Vec::new();
    let mut budget = culprit_model::limits::ResultBudget::new(limit);
    while let Some(row) = rows.next().map_err(|e| map_error(&e))? {
        let mut bytes = 0usize;
        for i in 0..columns.len() {
            let text = match row.get_ref(i).map_err(|e| map_error(&e))? {
                ValueRef::Text(t) => culprit_model::limits::text_bytes(t),
                ValueRef::Blob(_) => 40,
                _ => 0,
            };
            bytes = bytes.saturating_add(text);
        }
        if !budget.retain(culprit_model::limits::row_bytes(columns.len(), bytes)) {
            break;
        }
        let mut values = Vec::with_capacity(columns.len());
        for i in 0..columns.len() {
            values.push(match row.get_ref(i).map_err(|e| map_error(&e))? {
                ValueRef::Null => serde_json::Value::Null,
                ValueRef::Integer(n) => serde_json::Value::from(n),
                ValueRef::Real(f) => serde_json::Value::from(f),
                ValueRef::Text(t) => serde_json::Value::from(String::from_utf8_lossy(t).into_owned()),
                ValueRef::Blob(b) => serde_json::Value::from(blob(b.len())),
            });
        }
        out.push(values);
    }
    Ok(ResultSet {
        columns,
        rows: out,
        truncated: budget.truncated(),
        elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
        messages: budget.notice().into_iter().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{Capability, MeasurementScope, Source, SourceState};
    use culprit_protocol::{
        CollectionStop,
        declared_reads::{CheckedRow, CheckedRows, ReadRow, Shared, Texts},
    };
    use culprit_sqlite_knowledge::{
        catalog::sequences::Sequences,
        evidence::SqliteFact,
        foreign_keys::{BROKEN_ROWS, BrokenForeignKey},
        reads::{DeclaredRead, SEQUENCE_SOURCE},
    };

    #[test]
    fn interactive_results_share_row_and_byte_limits() {
        let conn = Connection::open_in_memory().unwrap();
        let result = run(&conn, "SELECT printf('%.*c', 9000000, 'x')", usize::MAX).unwrap();
        assert!(result.truncated && result.rows.is_empty());
        assert!(result.messages[0].contains("8 MiB"));
        let result = run(
            &conn,
            "WITH RECURSIVE c(x) AS (VALUES(0) UNION ALL SELECT x+1 FROM c WHERE x < 10001) SELECT x FROM c",
            usize::MAX,
        )
        .unwrap();
        assert_eq!(result.rows.len(), culprit_model::limits::MAX_RESULT_ROWS);
        assert!(result.truncated);
    }

    #[test]
    fn an_unavailable_virtual_module_does_not_fail_the_scan() {
        let mut conn = Connection::open_in_memory().unwrap();
        // Emulate a catalog written by an application with a module that this reader does not have.
        conn.execute_batch(
            "CREATE TABLE ordinary(id INTEGER PRIMARY KEY);
             PRAGMA writable_schema = ON;
             INSERT INTO sqlite_schema(type, name, tbl_name, rootpage, sql)
             VALUES('table', 'vectors', 'vectors', 0, 'CREATE VIRTUAL TABLE vectors USING module_not_installed(vector)');
             PRAGMA writable_schema = OFF;
             PRAGMA schema_version = 100;",
        )
        .unwrap();
        let s = snapshot(&mut conn, Path::new("demo.db"), "demo", Environment::Local, Instant::now())
            .unwrap()
            .into_fields();
        assert!(s.tables.iter().any(|t| t.name == "ordinary" && t.rows == Some(0.0)));
        assert!(s.tables.iter().any(|t| t.name == "vectors" && t.is_virtual() && t.definition.is_some()));
        assert!(s.notes.iter().any(|note| note.collector == "catalog" && note.message.text().contains("code 1")));
        assert!(s.notes.iter().all(|note| !note.message.text().contains("module_not_installed")));
        // The note names the table it is about, so its view finds it whatever language it is said in.
        let vectors = s.tables.iter().find(|t| t.name == "vectors").unwrap();
        let about = format!("{}.{}", vectors.schema, vectors.name);
        assert!(s.notes.iter().any(|n| n.table.as_deref() == Some(about.as_str())), "{:?}", s.notes);
    }

    #[test]
    fn virtual_tables_keep_their_schema_without_exposing_module_storage() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE documents (id INTEGER PRIMARY KEY, title TEXT UNIQUE);
             CREATE INDEX documents_title ON documents(title);
             CREATE VIRTUAL TABLE search USING fts5(title, tokenize = 'unicode61');
             INSERT INTO search(title) VALUES ('sample document');
             CREATE VIRTUAL TABLE bounds USING rtree(id, min_x, max_x, min_y, max_y);
             INSERT INTO bounds VALUES (1, 0, 1, 0, 1);
             CREATE TABLE other_content (id INTEGER PRIMARY KEY);
             CREATE TABLE search_archive (id INTEGER PRIMARY KEY);
             CREATE TABLE ordinary (id INTEGER PRIMARY KEY, note TEXT DEFAULT 'WITHOUT ROWID', doubled INTEGER GENERATED ALWAYS AS (id * 2) STORED);
             ATTACH ':memory:' AS other;
             CREATE TABLE other.documents (id INTEGER PRIMARY KEY);",
        )
        .unwrap();
        let s = snapshot(&mut conn, Path::new("demo.db"), "demo", Environment::Local, Instant::now())
            .unwrap()
            .into_fields();
        let names: Vec<_> = s.tables.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, ["bounds", "documents", "ordinary", "other_content", "search", "search_archive"]);
        for name in ["search", "bounds"] {
            let t = s.tables.iter().find(|t| t.name == name).unwrap();
            assert!(t.is_virtual());
            assert!(t.definition.as_deref().unwrap().starts_with("CREATE VIRTUAL TABLE"));
            assert_eq!((t.rows, t.total_bytes, t.data_bytes, t.index_bytes), (None, None, None, None));
            assert!(!s.indexes.iter().any(|i| i.table == name));
        }
        let search_columns: Vec<_> =
            s.columns.iter().filter(|c| c.table == "search").map(|c| c.name.as_str()).collect();
        assert_eq!(search_columns, ["title"]);
        assert!(s.columns.iter().any(|c| c.table == "ordinary" && c.name == "doubled" && c.generated));
        assert!(s.columns.iter().all(|c| names.contains(&c.table.as_str())));
        assert!(s.indexes.iter().all(|i| i.table == "documents"));
        assert!(s.tables.iter().filter(|t| !t.is_virtual()).all(|t| t.rows == Some(0.0)));
    }

    /// The file of a user for whom one read takes far too long.
    struct Slow<'a>(ScanFileSession<'a>);

    impl Slow<'_> {
        fn asked(sql: &str) -> &str {
            const NEVER_ENDS: &str =
                "WITH RECURSIVE n(x) AS (VALUES(0) UNION ALL SELECT x+1 FROM n) SELECT count(*) FROM n";
            if sql.ends_with("main.sqlite_sequence") { NEVER_ENDS } else { sql }
        }
    }

    impl Session for Slow<'_> {
        fn query(&mut self, sql: &str, parameters: &[&str]) -> Result<Vec<NativeRow>> {
            self.0.query(Self::asked(sql), parameters)
        }
    }

    impl FileSession for Slow<'_> {
        fn wal_bytes(&self) -> Result<Counter> {
            self.0.wal_bytes()
        }
    }

    impl ScanSession for Slow<'_> {
        fn allow_whole_file(&mut self, budget_ms: u32) {
            self.0.allow_whole_file(budget_ms);
        }
        fn read_whole_file(&mut self, sql: &str, parameters: &[&str]) -> Result<Vec<NativeRow>> {
            self.0.read_whole_file(Self::asked(sql), parameters)
        }
    }

    struct LastRow;

    impl ReadRow for LastRow {
        const TEXTS: Texts<Self> = Texts::None;
        const SHARED: Shared = Shared::Never;
        const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;
        fn key(&self) -> Result<String> {
            unreachable!("the read has no row")
        }
        fn is_valid(&self) -> bool {
            unreachable!("the read has no row")
        }
    }

    impl CheckedRow for LastRow {
        const SOURCE: &'static Source =
            &Source { name: SEQUENCE_SOURCE, reads: Source::BY_NAME, delivers: &[], needs: &[] };
        fn subject_key(&self) -> String {
            unreachable!("the read has no row")
        }
    }

    #[test]
    fn a_read_for_a_check_that_never_ends_costs_the_scan_only_its_own_rows() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE orders(id INTEGER PRIMARY KEY AUTOINCREMENT);").unwrap();
        let guard = culprit_model::limits::OperationGuard::new(culprit_model::limits::OBSERVE_TIMEOUT).unwrap();
        let (budget, path) = (CollectionBudget::upper_limits(), Path::new("demo.db"));
        let mut reader = CatalogReader::with_connection(&mut conn, &budget, scan_accounting());
        let operation = guard.handle();
        reader.monitor_progress(move || operation.stopped()).unwrap();
        let session = ScanFileSession { reader, path, operation: guard.handle(), whole_file_left: Duration::ZERO };
        let mut read = <Sequences as DeclaredRead>::READ;
        read.checked = Some(CheckedRows::of::<LastRow>());

        let scan = scan::acquire(&mut Slow(session), &[read], "demo".into(), None, "demo".into(), Environment::Local);
        let base = scan.unwrap().into_parts().0.into_fields();
        assert!(base.tables.iter().any(|table| table.name == "orders") && !base.settings.is_empty());
        let slow: Vec<_> = base.sources.iter().filter(|source| source.state == SourceState::Unavailable).collect();
        let [slow] = &slow[..] else { panic!("{slow:?}") };
        assert!(!guard.handle().stopped(), "whoever waits for the scan gets nothing once its own time is over");
        assert_eq!(slow.source, SEQUENCE_SOURCE);
        assert_eq!(slow.reason.as_ref().unwrap().text(), CollectionStop::TimedOut.error().message);
    }

    fn broken_keys(conn: &mut Connection) -> (culprit_model::SnapshotBase, Vec<BrokenForeignKey>) {
        let guard = culprit_model::limits::OperationGuard::new(culprit_model::limits::OBSERVE_TIMEOUT).unwrap();
        let started = Instant::now();
        let read = acquire(
            conn,
            Path::new("demo.db"),
            "demo".into(),
            Environment::Local,
            started,
            guard.handle(),
            scan_accounting(),
        );
        let (base, facts) = read.unwrap().into_parts();
        let keys = facts.into_iter().find_map(|seen| match seen.fact {
            SqliteFact::BrokenForeignKeys(broken) => Some(broken.keys),
            _ => None,
        });
        (base, keys.unwrap_or_default())
    }

    #[test]
    fn a_scan_lists_the_rows_that_break_a_declared_foreign_key() {
        let mut conn = Connection::open_in_memory().unwrap();
        // The connection of the application never ran PRAGMA foreign_keys = ON.
        conn.execute_batch(
            "PRAGMA foreign_keys = OFF;
             CREATE TABLE customers (id INTEGER PRIMARY KEY);
             CREATE TABLE orders (id INTEGER PRIMARY KEY, customer_id INTEGER REFERENCES customers,
                 \"it's\" INTEGER REFERENCES customers(id));
             CREATE TABLE codes (code TEXT PRIMARY KEY, customer_id INTEGER REFERENCES customers) WITHOUT ROWID;
             CREATE TABLE events (id INTEGER PRIMARY KEY, customer_id INTEGER REFERENCES customers);
             INSERT INTO customers VALUES (1);
             INSERT INTO orders VALUES (10, 1, 1), (11, 7, 1), (12, NULL, 1), (13, 1, 8), (14, 9, NULL);
             INSERT INTO codes VALUES ('a', 1), ('b', 2);
             WITH RECURSIVE c(x) AS (VALUES(1) UNION ALL SELECT x + 1 FROM c WHERE x < 1500)
             INSERT INTO events SELECT x, x FROM c;",
        )
        .unwrap();
        let (base, keys) = broken_keys(&mut conn);
        let seen = keys
            .iter()
            .map(|key| {
                let ids = key.row_ids.iter().take(3).map(String::as_str).collect::<Vec<_>>();
                (key.table.as_str(), key.columns.join(","), key.parent.as_str(), key.rows, key.more, ids)
            })
            .collect::<Vec<_>>();
        assert_eq!(
            seen,
            [
                ("codes", "customer_id".into(), "customers", 1, false, vec![]),
                ("events", "customer_id".into(), "customers", 1000, true, vec!["2", "3", "4"]),
                ("orders", "it's".into(), "customers", 1, false, vec!["13"]),
                ("orders", "customer_id".into(), "customers", 2, false, vec!["11", "14"]),
            ]
        );
        assert_eq!(base.source_outcome("foreign-key-check").unwrap().state, SourceState::Collected);
    }

    #[test]
    fn a_key_without_a_unique_parent_is_refused_for_its_own_table_only() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys = OFF;
             CREATE TABLE shops (id INTEGER PRIMARY KEY, name TEXT);
             CREATE TABLE deliveries (id INTEGER PRIMARY KEY, shop TEXT REFERENCES shops(name));
             CREATE TABLE orders (id INTEGER PRIMARY KEY, shop_id INTEGER REFERENCES shops);
             INSERT INTO deliveries VALUES (1, 'north');
             INSERT INTO orders VALUES (1, 5);",
        )
        .unwrap();
        let (base, keys) = broken_keys(&mut conn);
        assert_eq!(keys.iter().map(|key| key.table.as_str()).collect::<Vec<_>>(), ["orders"]);
        assert_eq!(base.source_outcome("foreign-key-check").unwrap().state, SourceState::Partial);
        let about = |note: &&culprit_model::CollectorNote| note.table.as_deref() == Some("main.deliveries");
        assert_eq!(base.fields().notes.iter().filter(about).count(), 1);
    }

    #[test]
    fn all_reads_of_the_whole_file_share_one_time_limit() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE parents (id INTEGER PRIMARY KEY);
             CREATE TABLE children (id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES parents);
             WITH RECURSIVE c(x) AS (VALUES(1) UNION ALL SELECT x + 1 FROM c WHERE x < 5000)
             INSERT INTO parents SELECT x FROM c;
             INSERT INTO children SELECT id, id FROM parents;",
        )
        .unwrap();
        let guard = culprit_model::limits::OperationGuard::new(culprit_model::limits::OBSERVE_TIMEOUT).unwrap();
        let budget = CollectionBudget::upper_limits();
        let reader = CatalogReader::with_connection(&mut conn, &budget, scan_accounting());
        let mut session = ScanFileSession {
            reader,
            path: Path::new("demo.db"),
            operation: guard.handle(),
            whole_file_left: Duration::ZERO,
        };
        let check = |session: &mut ScanFileSession<'_>| session.read_whole_file(BROKEN_ROWS, &["children"]);
        let stopped = check(&mut session).unwrap_err();
        assert_eq!(stopped.code, culprit_model::ErrorCode::Timeout, "SQLite stops in the middle of its check");
        session.allow_whole_file(60_000);
        assert_eq!(check(&mut session).unwrap(), Vec::<NativeRow>::new());
        let left = session.whole_file_left;
        assert!(left < Duration::from_secs(60), "the first read used some of the time");
        check(&mut session).unwrap();
        assert!(session.whole_file_left < left, "and the second one uses what is left");
        // The limit was for these reads only.
        session.whole_file_left = Duration::ZERO;
        check(&mut session).unwrap_err();
        assert_eq!(session.query("SELECT count(*) FROM children", &[]).unwrap(), [[Some("5000".to_owned())]]);
    }

    #[test]
    fn a_table_without_rowid_has_a_total_though_its_key_has_no_size_of_its_own() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE orders (code TEXT PRIMARY KEY, state TEXT) WITHOUT ROWID;
             CREATE INDEX by_state ON orders(state);
             INSERT INTO orders VALUES ('a', 'open');",
        )
        .unwrap();
        let s = snapshot(&mut conn, Path::new("demo.db"), "demo", Environment::Local, Instant::now())
            .unwrap()
            .into_fields();
        let table = &s.tables[0];
        let index = s.indexes.iter().find(|index| index.name == "by_state").unwrap();
        assert!(s.indexes.iter().any(|index| index.is_clustered && index.size_bytes.is_none()));
        assert!(index.size_bytes.is_some());
        assert_eq!(table.index_bytes, index.size_bytes);
        assert_eq!(table.total_bytes, table.data_bytes.zip(index.size_bytes).map(|(data, index)| data + index));
        assert!(table.total_bytes.is_some());
    }

    #[test]
    fn statistics_on_an_older_index_do_not_cover_an_index_added_later() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE items(id INTEGER PRIMARY KEY, a TEXT, b TEXT); CREATE INDEX old_index ON items(a); INSERT INTO items(a,b) VALUES ('a','b'); ANALYZE; CREATE INDEX new_index ON items(b);").unwrap();
        let s = snapshot(&mut conn, Path::new("demo.db"), "demo", Environment::Local, Instant::now())
            .unwrap()
            .into_fields();
        assert!(s.server.has(Capability::Statistics));
        assert_eq!(s.indexes.iter().find(|i| i.name == "old_index").unwrap().has_statistics, Some(true));
        assert_eq!(s.indexes.iter().find(|i| i.name == "new_index").unwrap().has_statistics, Some(false));
    }

    // The false flags: two expression indexes were both "(expression)", and a NOCASE index the same as the plain one,
    // so each pair read as duplicates to drop.
    #[test]
    fn expression_keys_and_collations_tell_indexes_apart() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE u (id INTEGER PRIMARY KEY, email TEXT, status TEXT);
             CREATE INDEX a ON u (lower(email));
             CREATE INDEX b ON u (substr(email, 1, 3) DESC);
             CREATE INDEX c ON u (status COLLATE NOCASE);
             CREATE INDEX d ON u (status);",
        )
        .unwrap();
        let indexes = snapshot(&mut conn, Path::new("demo.db"), "demo", Environment::Local, Instant::now())
            .unwrap()
            .into_fields()
            .indexes;
        let of = |n: &str| indexes.iter().find(|i| i.name == n).unwrap();
        assert_eq!(of("a").columns, vec!["(lower(email))"]);
        assert_eq!(of("b").columns, vec!["(substr(email, 1, 3)) DESC"]);
        assert_eq!(of("c").opclasses, Some(vec!["COLLATE NOCASE".to_string()]));
        assert_eq!((of("d").columns.clone(), of("d").opclasses.clone()), (vec!["status".to_string()], None));
    }

    #[test]
    fn multiline_trigger_header_ignores_dml_keywords_inside_body() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE orders (id INTEGER PRIMARY KEY, total INTEGER, is_deleted INTEGER);
             CREATE TABLE audit_log (id INTEGER PRIMARY KEY, msg TEXT);
             CREATE TRIGGER update_audit_on_insert AFTER INSERT
             ON orders
             BEGIN
               UPDATE audit_log SET msg = 'inserted';
               DELETE FROM audit_log WHERE id < 0;
             END;
             CREATE TRIGGER trg_delete_flag AFTER UPDATE OF is_deleted ON orders
             BEGIN
               INSERT INTO audit_log(id, msg) VALUES (NEW.id, 'deleted') ON CONFLICT(id) DO NOTHING;
             END;",
        )
        .unwrap();
        let s = snapshot(&mut conn, Path::new("demo.db"), "demo", Environment::Local, Instant::now())
            .unwrap()
            .into_fields();
        let orders = s.tables.iter().find(|t| t.name == "orders").unwrap();
        let opts = &orders.storage.as_ref().unwrap().options;
        assert_eq!(opts, &["trigger=trg_delete_flag:U", "trigger=update_audit_on_insert:I"]);
    }
}
