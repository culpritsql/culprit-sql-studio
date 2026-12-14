//! SQL Server error capture advice scoped to the selected database.

use culprit_check_kit::query_health::{FailureSource, StatementPolicy};
use culprit_model::{AdviceIdentifierQuote, AdviceSql, Fix, Result, SensitiveKind, ServerInfo, SuggestedSql, t};
use culprit_mssql_portable::{advice_fragments as sql, quote_event_session_identifier, quote_unicode_string};

pub const STATEMENT_POLICY: StatementPolicy = StatementPolicy {
    family: crate::statement_family::POLICY,
    failures: Some(FailureSource::WindowedAborts { capture: capture_errors }),
    read_versioning_disabled: |settings| crate::catalog::settings::read_committed_snapshot(settings) == Some(false),
    ..StatementPolicy::EMPTY
};

fn capture_errors(server: &ServerInfo) -> Fix {
    let azure = server.on(culprit_model::Platform::AzureSqlDatabase);
    let sql = event_session_sql("culprit_errors", azure, Capture::Errors(&server.database))
        .and_then(|start| {
            let stop = event_session_drop("culprit_errors", azure)?;
            let mut statement = AdviceSql::builder();
            statement.fragment(sql::XE_INTRO).push_advice(start).fragment(sql::NEWLINE).push_advice(stop);
            Ok(SuggestedSql::advice(statement.build()))
        })
        .ok();
    Fix { summary: t!("check.failing_query.fix.capture_errors"), sql, cost: None }
}

/// Only the two registered event definitions can appear in the generated DDL.
pub(crate) enum Capture<'a> {
    Errors(&'a str),
    Escalations(&'a str),
}

impl Capture<'_> {
    fn definition(&self, azure: bool) -> Result<AdviceSql> {
        let mut statement = AdviceSql::builder();
        let database = match *self {
            Self::Errors(database) => {
                statement.fragment(sql::XE_ERRORS);
                Some(database)
            }
            Self::Escalations(database) => {
                statement.fragment(sql::XE_ESCALATIONS);
                (!azure).then(|| {
                    statement.fragment(sql::XE_FILTER);
                    database
                })
            }
        };
        if let Some(database) = database {
            quote_unicode_string(database)?;
            statement.sensitive(SensitiveKind::DatabaseName, database, AdviceIdentifierQuote::UnicodeStringLiteral);
        }
        statement.fragment(sql::XE_TARGET);
        if matches!(self, Self::Escalations(_)) && !azure {
            statement.fragment(sql::XE_STARTUP);
        }
        Ok(statement.build())
    }
}

fn scope(azure: bool) -> culprit_model::AdviceFragment {
    if azure { sql::XE_ON_DB } else { sql::XE_ON_SERVER }
}

/// A second finding can reuse the same session whether or not it was already running.
pub(crate) fn event_session_sql(name: &str, azure: bool, capture: Capture<'_>) -> Result<AdviceSql> {
    use AdviceIdentifierQuote::{EventSession, UnicodeStringLiteral};
    quote_event_session_identifier(name)?;
    let (defined, running) = if azure {
        (sql::XE_CREATE_IF_DB, sql::XE_RUNNING_DB)
    } else {
        (sql::XE_CREATE_IF_SERVER, sql::XE_RUNNING_SERVER)
    };
    let mut statement = AdviceSql::builder();
    statement
        .fragment(defined)
        .schema_object(name, UnicodeStringLiteral)
        .fragment(sql::XE_CREATE)
        .schema_object(name, EventSession)
        .fragment(scope(azure))
        .push_advice(capture.definition(azure)?)
        .fragment(running)
        .schema_object(name, UnicodeStringLiteral)
        .fragment(sql::XE_ALTER)
        .schema_object(name, EventSession)
        .fragment(scope(azure))
        .fragment(sql::XE_START);
    Ok(statement.build())
}

/// Keep removal commented out so running the recommendation never drops a session.
pub(crate) fn event_session_drop(name: &str, azure: bool) -> Result<AdviceSql> {
    quote_event_session_identifier(name)?;
    let mut statement = AdviceSql::builder();
    statement
        .fragment(sql::XE_DROP)
        .schema_object(name, AdviceIdentifierQuote::EventSession)
        .fragment(scope(azure))
        .fragment(sql::SEMICOLON);
    Ok(statement.build())
}

#[cfg(test)]
mod tests {
    use super::*;

    use culprit_model::AdviceDisclosure;
    use culprit_mssql_portable::PROFILE;

    fn render(sql: AdviceSql) -> String {
        sql.render(AdviceDisclosure::Granted, PROFILE.dialect(), PROFILE.grammar()).unwrap()
    }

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
        let redacted = escaped.render(AdviceDisclosure::Redacted, PROFILE.dialect(), PROFILE.grammar()).unwrap();
        assert!(redacted.contains("sqlserver.database_name = [database])") && !redacted.contains("brien"));
        let escaped = escaped.render(AdviceDisclosure::Granted, PROFILE.dialect(), PROFILE.grammar()).unwrap();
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
        let sql = render(event_session_sql("o'brien]xe", false, Capture::Errors("shop")).unwrap());
        assert!(sql.contains("WHERE name = N'o''brien]xe'"), "{sql}");
        assert!(sql.contains("CREATE EVENT SESSION [o'brien]]xe] ON SERVER"), "{sql}");
        assert!(sql.contains("ALTER EVENT SESSION [o'brien]]xe] ON SERVER STATE = START;"), "{sql}");
        let drop = render(event_session_drop("o'brien]xe", false).unwrap());
        assert!(drop.ends_with("DROP EVENT SESSION [o'brien]]xe] ON SERVER;"), "{drop}");
        assert!(event_session_sql("bad\nDROP DATABASE master", false, Capture::Errors("shop")).is_err());
        assert!(event_session_drop("bad\nDROP DATABASE master", false).is_err());
        assert!(event_session_sql("culprit_errors", false, Capture::Errors("ADD TARGET\0")).is_err());
    }
}
