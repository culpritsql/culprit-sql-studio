//! SQL Server error capture advice scoped to the selected database.

use culprit_model::{Fix, ServerInfo, t};

pub fn capture_errors(server: &ServerInfo) -> Fix {
    let azure = server.on(culprit_model::Platform::AzureSqlDatabase);
    // One session catches every failing statement's errors: each finding's fix starts the same one, once.
    let start = event_session_sql(
        "culprit_errors",
        azure,
        &format!(
            "ADD EVENT sqlserver.error_reported (\n  ACTION (sqlserver.client_app_name, sqlserver.sql_text)\n  WHERE severity >= 11 AND sqlserver.database_name = N'{}')\nADD TARGET package0.ring_buffer",
            server.database.replace('\'', "''")
        ),
    );
    Fix {
        summary: t!("check.failing_query.fix.capture_errors"),
        sql: Some(format!(
            "-- Capture errors raised in this database (one session for every failing statement: once is enough)\n{start}\n{}",
            event_session_drop("culprit_errors", azure)
        )),
        cost: None,
    }
}

/// The SQL that starts the Extended Events session `name`, written the same way by every fix that asks for one: one
/// session catches what every finding of its kind needs, so the fix creates it only where it isn't defined yet and
/// starts it only where it isn't running, and a second finding's fix runs as well as the first. `definition` is what
/// follows `CREATE EVENT SESSION <name> ON <scope>` (its events and target), one clause a line. Per database on Azure
/// SQL Database, where a session can't see other databases; per server elsewhere. [`event_session_drop`] is the line
/// that stops it.
pub fn event_session_sql(name: &str, azure_sql_database: bool, definition: &str) -> String {
    let (scope, defined, running) = if azure_sql_database {
        ("DATABASE", "sys.database_event_sessions", "sys.dm_xe_database_sessions")
    } else {
        ("SERVER", "sys.server_event_sessions", "sys.dm_xe_sessions")
    };
    let body: String = definition.lines().map(|l| format!("\n    {l}")).collect();
    format!(
        "IF NOT EXISTS (SELECT 1 FROM {defined} WHERE name = N'{name}')\n    \
         CREATE EVENT SESSION {name} ON {scope}{body};\n\
         IF NOT EXISTS (SELECT 1 FROM {running} WHERE name = N'{name}')\n    \
         ALTER EVENT SESSION {name} ON {scope} STATE = START;"
    )
}

/// The comment that ends a fix's SQL starting [`event_session_sql`]'s session: how to stop and remove it once it has
/// caught what was needed. A comment, so running the fix's SQL never drops what it just started.
pub fn event_session_drop(name: &str, azure_sql_database: bool) -> String {
    let scope = if azure_sql_database { "DATABASE" } else { "SERVER" };
    format!("-- Once it has caught what you need, stop and remove it: DROP EVENT SESSION {name} ON {scope};")
}
