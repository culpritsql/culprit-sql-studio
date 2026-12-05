//! What the SQLite provider says to a person, word for word: opening errors with their hints, why a file's scan locks
//! a capability, its notes, and what a pasted plan can't be read for. These pin the English as the catalog speaks it.

use std::path::PathBuf;

use culprit_core::{ConnectionSpec, Coverage, Error, MissingCapability, SshConfig};
use rusqlite::{Connection, ffi};

use crate::collect::*;
use culprit_sqlite_knowledge::scan::{
    columns_unavailable, journal_mode_unknown, pragmas_partial, record_capabilities, sizes_unknown, wal_unreadable,
};

fn said(error: &Error) -> String {
    match &error.hint {
        Some(hint) => format!("{} | {hint}", error.message),
        None => error.message.clone(),
    }
}

fn reasons(missing: &[MissingCapability]) -> String {
    missing
        .iter()
        .map(|m| {
            format!(
                "{:?}: {} | {}",
                m.capability,
                m.reason,
                m.fix.as_ref().map(culprit_core::LocalizedText::text).unwrap_or("-")
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn opening_a_file() {
    let refused = |spec: ConnectionSpec| said(&crate::SqliteProvider::new(&spec).err().expect("refused"));
    assert_eq!(refused(ConnectionSpec::default()), "A SQLite connection needs the database file's path");
    let ssh = SshConfig { destination: "bastion".into(), port: None, identity_file: None };
    assert_eq!(
        refused(ConnectionSpec { database: Some("shop.db".into()), ssh: Some(ssh), ..Default::default() }),
        "SQLite opens a local file and cannot use SSH forwarding"
    );
    assert_eq!(
        said(&crate::open(&PathBuf::from("/nonexistent/culprit/shop.sqlite")).unwrap_err()),
        "No SQLite file at /nonexistent/culprit/shop.sqlite | Check the path; Culprit opens existing files only, \
         read-only."
    );
}

#[test]
fn sqlite_errors() {
    let failure = |code: i32, message: &str| {
        crate::map_error(&rusqlite::Error::SqliteFailure(ffi::Error::new(code), Some(message.into())))
    };
    assert_eq!(
        said(&failure(ffi::SQLITE_INTERRUPT, "interrupted")),
        "Database operation failed: Cancelled (code 9) | Add a more selective filter or simplify the query."
    );
    assert_eq!(
        said(&failure(ffi::SQLITE_BUSY, "database is locked")),
        "Database operation failed: Resource contention (code 5) | SQLite reported a busy or locked file. Another connection or a conflicting transaction \
         can cause this; the error does not measure how long it held the lock. Culprit's read waits at most two \
         seconds where SQLite permits waiting."
    );
    assert_eq!(
        said(&failure(ffi::SQLITE_READONLY, "attempt to write a readonly database")),
        "Database operation failed: Permission denied (code 8) | Culprit opens SQLite files read-only and never writes to them."
    );
    assert_eq!(
        said(&failure(ffi::SQLITE_ERROR, "no such table: x")),
        "Database operation failed: Other failure (code 1)"
    );
    assert_eq!(said(&crate::task_stopped()), "The SQLite task stopped");
    assert_eq!(said(&crate::execution_unavailable()), "SQLite execution is unavailable");
}

#[test]
fn generic_sqlite_errors_keep_the_result_code_without_guessing_from_the_message() {
    let error = crate::map_error(&rusqlite::Error::SqliteFailure(
        ffi::Error::new(ffi::SQLITE_ERROR),
        Some("no such column: private-sqlite-value".into()),
    ));
    assert!(matches!(
        error.diagnostic().unwrap().class,
        Some(culprit_core::error::FailureClass::Database {
            kind: culprit_core::error::DatabaseFailure::Other,
            code: Some(culprit_core::error::DatabaseCode::Number(1)),
        })
    ));
    assert!(!format!("{error:?}").contains("private-sqlite-value"));
    assert!(culprit_core::error::local_operation_error_detail(&error).unwrap().contains("private-sqlite-value"));
}

#[test]
fn what_a_file_scan_notes() {
    let mut coverage = Coverage::default();
    record_capabilities(&mut coverage, false, Err("the file is 5.0 GB".into()));
    let (_, missing, _) = coverage.finish();
    assert_eq!(
        reasons(&missing),
        "Statistics: The file has no planner statistics (sqlite_stat1): the planner guesses how many rows each step reads. | ANALYZE;
TableStats: Row counts are unknown: the file is 5.0 GB. | -
QueryLog: SQLite keeps no history of the statements it ran. Culprit can read them from the log Rails, Django, Entity Framework Core or Phoenix already writes: add it to the connection (`culprit conn set <name> --query-log <file>`, or Add query log in the app). | -
IndexUsage: SQLite keeps no record of which indexes queries use. | -
WaitStats: SQLite has no server, so nothing records waits. | -
Sessions: SQLite has no server, so no sessions to list. | -"
    );
    let mut conn = Connection::open_in_memory().unwrap();
    let snapshot = snapshot(
        &mut conn,
        std::path::Path::new("example.sqlite"),
        "example",
        culprit_core::Environment::Local,
        std::time::Instant::now(),
    )
    .unwrap();
    let reason = |name: &str| snapshot.source_outcome(name).and_then(|o| o.reason_text().map(str::to_owned));
    assert_eq!(
        reason("statistics").as_deref(),
        Some("The file has no sqlite_stat1 table; ANALYZE has not recorded planner statistics.")
    );
    assert_eq!(reason("wal_file").as_deref(), Some("The database is not using WAL journal mode."));

    use culprit_sqlite_knowledge::file::{JournalMode, full_file_budget_ms};
    let missing_dbstat = full_file_budget_ms(false, None, JournalMode::Wal).unwrap_err();
    let above_limit =
        |bytes, mode| full_file_budget_ms(true, Some(culprit_model::Counter::new(bytes)), mode).unwrap_err().render();
    assert_eq!(missing_dbstat.render(), "this SQLite library has no dbstat table to measure them");
    assert_eq!(
        above_limit(5_000_000_000, JournalMode::Wal),
        "the file is 4.7 GB: Culprit doesn't read that much of it to count"
    );
    assert_eq!(
        above_limit(200_000_000, JournalMode::Delete),
        "the file is 191 MB with a rollback journal, where reading it whole would make the application's writes wait"
    );
    assert_eq!(
        reading_stopped(&rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_INTERRUPT),
            None
        ))
        .render(),
        "reading every page stopped (the sqlite statement was cancelled or reached its execution deadline)"
    );
    assert_eq!(
        sizes_unknown(&missing_dbstat).render(),
        "Table and index sizes are unknown: this SQLite library has no dbstat table to measure them."
    );
    assert_eq!(
        columns_unavailable("docs", "no such module: fts9").render(),
        "Columns of main.docs are unavailable: no such module: fts9. The table's original definition is retained."
    );
    assert_eq!(pragmas_partial().render(), "Some file pragmas were not available from this SQLite library.");
    assert_eq!(wal_unreadable().render(), "WAL file size could not be read; no file contents were inspected.");
    assert_eq!(
        journal_mode_unknown().render(),
        "The journal mode was unavailable, so WAL file health could not be assessed."
    );
    assert_eq!(blob(12), "<12 bytes>");
    assert_eq!(blob(1), "<1 byte>");
    assert_eq!(blob(12345), "<12345 bytes>");
}

#[test]
fn plans() {
    use crate::plan::explain;
    use culprit_sqlite_portable::plan::{parse_text_in, plan_from_rows_for_grammar};
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)").unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&culprit_core::engine_ids::SQLITE).unwrap();
    let grammar = owner.grammar();
    let plan = explain(&conn, "SELECT name FROM t WHERE id = ?", grammar).unwrap();
    let reason = "Planned without parameter values: with statistics that hold value distributions, the chosen index \
                  can depend on them.";
    assert_eq!(plan.facts.generic_plan_reason.as_deref(), Some(reason));
    assert_eq!(plan.props.get("Generic Plan").map(String::as_str), Some(reason));

    let text = |t: &str| said(&parse_text_in(t, owner.plan_policy()).unwrap_err());
    assert_eq!(text("QUERY PLAN\nSCAN t"), "Line 2 isn't a plan step");
    assert_eq!(text("QUERY PLAN\n   |--SCAN t"), "Line 2 skips a parent level");
    assert_eq!(text("1|0|0"), "A SQLite plan row must be id|parent|notused|detail");
    assert_eq!(text("QUERY PLAN"), "The plan has no steps");
    let many = std::iter::repeat_n("1|0|0|SCAN t", 10_001).collect::<Vec<_>>().join("\n");
    assert_eq!(text(&many), "The SQLite plan exceeds 10000 steps");

    let rows = |rows: &[(i64, i64, &str)]| {
        let rows: Vec<(i64, i64, String)> = rows.iter().map(|(a, b, c)| (*a, *b, c.to_string())).collect();
        said(&plan_from_rows_for_grammar("", &rows, grammar).unwrap_err())
    };
    assert_eq!(rows(&[(0, 0, "SCAN t")]), "SQLite plan step IDs must be unique positive 32-bit integers");
    assert_eq!(rows(&[(1, 5, "SCAN t")]), "The SQLite plan references a missing parent step");
    assert_eq!(rows(&[(1, 2, "SCAN t"), (2, 1, "SCAN u")]), "The SQLite plan contains a cycle between steps");
    let deep: Vec<(i64, i64, &str)> = (1..=40).map(|i| (i, i - 1, "SCAN t")).collect();
    assert_eq!(rows(&deep), "The SQLite plan exceeds 32 nested steps");
    let wide: Vec<(i64, i64, String)> = (1..=10_001).map(|i| (i, 0, "SCAN t".to_string())).collect();
    assert_eq!(
        said(&plan_from_rows_for_grammar("", &wide, grammar).unwrap_err()),
        "The SQLite plan exceeds 10000 steps"
    );
}
