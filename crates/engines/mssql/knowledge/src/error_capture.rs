//! SQL Server error capture advice scoped to the selected database.

use culprit_model::{Error, Fix, Result, ServerInfo, t};
use culprit_mssql_portable::{quote_event_session_identifier, quote_unicode_string};

pub fn capture_errors(server: &ServerInfo) -> Fix {
    let azure = server.on(culprit_model::Platform::AzureSqlDatabase);
    // One session catches every failing statement's errors: each finding's fix starts the same one, once.
    let sql = quote_unicode_string(&server.database)
        .and_then(|database| {
            let start = event_session_sql(
                "culprit_errors",
                azure,
                &format!(
                    "ADD EVENT sqlserver.error_reported (\n  ACTION (sqlserver.client_app_name, sqlserver.sql_text)\n  WHERE severity >= 11 AND sqlserver.database_name = {database})\nADD TARGET package0.ring_buffer",
                ),
            )?;
            let stop = event_session_drop("culprit_errors", azure)?;
            Ok(format!(
                "-- Capture errors raised in this database (one session for every failing statement: once is enough)\n{start}\n{stop}",
            ))
        })
        .ok();
    Fix { summary: t!("check.failing_query.fix.capture_errors"), sql, cost: None }
}

/// The SQL that starts the Extended Events session `name`, written the same way by every fix that asks for one: one
/// session catches what every finding of its kind needs, so the fix creates it only where it isn't defined yet and
/// starts it only where it isn't running, and a second finding's fix runs as well as the first. `definition` is what
/// follows `CREATE EVENT SESSION <name> ON <scope>` (its events and target), one clause a line. Per database on Azure
/// SQL Database, where a session can't see other databases; per server elsewhere. [`event_session_drop`] is the line
/// that stops it.
pub fn event_session_sql(name: &str, azure_sql_database: bool, definition: &str) -> Result<String> {
    if definition.contains('\0') {
        return Err(Error::invalid(t!("collection.invalid_source")));
    }
    let quoted_name = quote_unicode_string(name)?;
    let ident = quote_event_session_identifier(name)?;
    let (scope, defined, running) = if azure_sql_database {
        ("DATABASE", "sys.database_event_sessions", "sys.dm_xe_database_sessions")
    } else {
        ("SERVER", "sys.server_event_sessions", "sys.dm_xe_sessions")
    };
    let body: String = definition.lines().map(|l| format!("\n    {l}")).collect();
    Ok(format!(
        "IF NOT EXISTS (SELECT 1 FROM {defined} WHERE name = {quoted_name})\n    \
         CREATE EVENT SESSION {ident} ON {scope}{body};\n\
         IF NOT EXISTS (SELECT 1 FROM {running} WHERE name = {quoted_name})\n    \
         ALTER EVENT SESSION {ident} ON {scope} STATE = START;"
    ))
}

/// The comment that ends a fix's SQL starting [`event_session_sql`]'s session: how to stop and remove it once it has
/// caught what was needed. A comment, so running the fix's SQL never drops what it just started.
pub fn event_session_drop(name: &str, azure_sql_database: bool) -> Result<String> {
    let ident = quote_event_session_identifier(name)?;
    let scope = if azure_sql_database { "DATABASE" } else { "SERVER" };
    Ok(format!("-- Once it has caught what you need, stop and remove it: DROP EVENT SESSION {ident} ON {scope};"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(database: &str) -> ServerInfo {
        ServerInfo {
            engine: crate::ID,
            product: "SQL Server 2022".into(),
            version: "16.0.4150.1".into(),
            edition: None,
            cloud: None,
            platform: None,
            database: database.into(),
            database_size_bytes: None,
            started_at: None,
            read_only_session: true,
            capabilities: Vec::new(),
            missing: Vec::new(),
        }
    }

    #[test]
    fn capture_errors_omits_sql_for_control_chars_or_batch_splitting_database_name() {
        let escaped = capture_errors(&server("o'brien")).sql.expect("ordinary quoted database name emits DDL");
        assert!(escaped.contains("sqlserver.database_name = N'o''brien')"), "{escaped}");

        for bad in [
            "shop')\nGO\nDROP DATABASE master;--",
            "shop\r\nGO\r\nEXEC xp_cmdshell 'x'",
            "shop\0evil",
            "shop\u{2028}GO",
        ] {
            let fix = capture_errors(&server(bad));
            assert!(fix.sql.is_none(), "unsafe database name {bad:?} must not emit advice DDL: {:?}", fix.sql);
        }
    }

    #[test]
    fn event_session_sql_and_drop_quote_special_names_and_reject_control_chars() {
        let sql = event_session_sql("o'brien]xe", false, "ADD TARGET package0.ring_buffer").unwrap();
        assert!(sql.contains("WHERE name = N'o''brien]xe'"), "{sql}");
        assert!(sql.contains("CREATE EVENT SESSION [o'brien]]xe] ON SERVER"), "{sql}");
        assert!(sql.contains("ALTER EVENT SESSION [o'brien]]xe] ON SERVER STATE = START;"), "{sql}");
        let drop = event_session_drop("o'brien]xe", false).unwrap();
        assert!(drop.ends_with("DROP EVENT SESSION [o'brien]]xe] ON SERVER;"), "{drop}");
        assert!(event_session_sql("bad\nDROP DATABASE master", false, "ADD TARGET package0.ring_buffer").is_err());
        assert!(event_session_drop("bad\nDROP DATABASE master", false).is_err());
        assert!(event_session_sql("culprit_errors", false, "ADD TARGET\0").is_err());
    }
}
