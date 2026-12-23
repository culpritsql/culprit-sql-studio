//! Changes MySQL and MariaDB date themselves: a table's CREATE_TIME moves whenever ALTER TABLE rebuilds or changes it
//! (adding an index or a column included), routines and triggers keep when they were created or altered, and MySQL 8
//! records when each global setting was last SET. Catalog and performance_schema only.

use crate::catalog::{
    CatalogChange, CatalogChangeKind, RECORDED_ROUTINES_SQL, RECORDED_SETTINGS_SQL, RECORDED_TABLES_SQL,
    RECORDED_TRIGGERS_SQL, decode_routine_change, decode_setting_change, decode_table_change, decode_trigger_change,
};
use crate::reads::{
    Flavor,
    session::{Rec, VERSION_SQL, Value, query, query_with, read_version},
};
use culprit_model::{Result, i18n::Message, message, period::sql_timestamp};

/// Changes to `database` since `since`. The session has no default database, so these reads never count as the
/// application's workload where the server keeps no statement text to tell them apart (MySQL 5.7, MariaDB).
pub async fn changes(
    conn: &mut impl crate::reads::session::QueryRead,
    database: &str,
    since: &str,
) -> Result<Vec<CatalogChange>> {
    // The session runs in UTC, so TIMESTAMP columns compare and print in UTC.
    let Some(since_utc) = sql_timestamp(since) else { return Ok(Vec::new()) };
    let schema_since = || vec![Value::from(database), Value::from(since_utc.as_str())];
    let mut out = Vec::new();
    for r in query_with(conn, RECORDED_TABLES_SQL, schema_since()).await? {
        if let Some(change) = decode_table_change(&r) {
            out.push(change);
        }
    }
    let mut dated = |list, rows: Result<Vec<Rec>>, decode: fn(&Rec) -> Option<CatalogChange>, title: Message| match rows
    {
        Ok(rows) => out.extend(rows.iter().filter_map(decode)),
        Err(error) => {
            let kind = CatalogChangeKind::Unread { list, title, reason: error.message_source() };
            out.push(CatalogChange { kind, at: since.into() });
        }
    };
    let rows = query_with(conn, RECORDED_ROUTINES_SQL, schema_since()).await;
    dated("routines", rows, decode_routine_change, message!("provider.mysql.change.unread.routines"));
    let rows = query_with(conn, RECORDED_TRIGGERS_SQL, schema_since()).await;
    dated("triggers", rows, decode_trigger_change, message!("provider.mysql.change.unread.triggers"));
    // MySQL 8 dates every runtime SET. These only date setting changes the scans saw.
    let version = read_version(&query(conn, VERSION_SQL).await?)?;
    if Flavor::of_version(&version) == Flavor::Mysql && Flavor::Mysql.version_at_least(&version, [8, 0, 0]) {
        let rows = query_with(conn, RECORDED_SETTINGS_SQL, vec![Value::from(since_utc.as_str())]).await;
        dated("settings", rows, decode_setting_change, message!("provider.mysql.change.unread.settings"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::testing::{Read, complete};
    use culprit_model::{
        error::ErrorCode,
        events::{ChangeEvent, EventKind},
    };

    fn version(text: &str) -> Result<Vec<Rec>> {
        Ok(vec![Rec::from_values(vec![("version", text.into())])])
    }

    fn denied() -> Result<Vec<Rec>> {
        Err(culprit_model::Error::new(ErrorCode::PermissionDenied, "command denied"))
    }

    fn events(replies: Vec<Result<Vec<Rec>>>) -> Vec<ChangeEvent<()>> {
        let mut reader = Read::with(replies);
        let found = complete(changes(&mut reader, "shop", "2026-10-11T12:00:00Z")).unwrap();
        assert!(reader.replies.is_empty(), "every scripted read is sent");
        found.into_iter().map(Into::into).collect()
    }

    #[test]
    fn a_list_of_changes_that_cannot_be_read_says_so() {
        let found = events(vec![Ok(vec![]), denied(), denied(), version("8.4.3"), denied()]);
        let said: Vec<_> = found.iter().map(|event| (event.object.as_deref().unwrap(), event.title.text())).collect();
        assert_eq!(
            said,
            [
                ("routines", "Couldn't read which procedures and functions were created or altered"),
                ("triggers", "Couldn't read which triggers were created"),
                ("settings", "Couldn't read when server settings were last set"),
            ]
        );
        assert!(found.iter().all(|event| event.kind == EventKind::NotCompared && event.action.is_none()));
        assert!(found.iter().all(|event| event.detail.as_ref().is_some_and(|why| why.text() == "command denied")));
    }

    #[test]
    fn a_server_that_never_dates_its_settings_is_not_asked() {
        for server in ["5.7.44", "11.8.2-MariaDB"] {
            assert!(events(vec![Ok(vec![]), Ok(vec![]), Ok(vec![]), version(server)]).is_empty());
        }
    }
}
