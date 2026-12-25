//! Changes MySQL and MariaDB date themselves: a table's CREATE_TIME moves whenever ALTER TABLE rebuilds or changes it
//! (adding an index or a column included), routines and triggers keep when they were created or altered, and MySQL 8
//! records when each global setting was last SET. Catalog and performance_schema only.

use crate::catalog::{
    CatalogChange, RECORDED_MAX_CHANGES, RECORDED_ROUTINES_SQL, RECORDED_SETTINGS_SQL, RECORDED_TABLES_SQL,
    RECORDED_TRIGGERS_SQL, decode_routine_change, decode_setting_change, decode_table_change, decode_trigger_change,
};
use crate::reads::{
    Flavor,
    session::{Rec, VERSION_SQL, Value, query, query_with, read_version},
};
use culprit_model::{Bounded, Result, catalog::CatalogChangeEvent, i18n::Message, message, period::sql_timestamp};

/// Changes to `database` since `since`. The session has no default database, so these reads never count as the
/// application's workload where the server keeps no statement text to tell them apart (MySQL 5.7, MariaDB).
pub async fn changes(
    conn: &mut impl crate::reads::session::QueryRead,
    database: &str,
    since: &str,
) -> Result<Vec<CatalogChangeEvent>> {
    // The session runs in UTC, so TIMESTAMP columns compare and print in UTC.
    let Some(since_utc) = sql_timestamp(since) else { return Ok(Vec::new()) };
    let schema_since = || vec![Value::from(database), Value::from(since_utc.as_str())];
    let rows = query_with(conn, RECORDED_TABLES_SQL, schema_since()).await?;
    let mut out = newest("tables", rows, decode_table_change, since);
    let mut dated = |list, rows: Result<Vec<Rec>>, decode, title: Message| match rows {
        Ok(rows) => out.extend(newest(list, rows, decode, since)),
        Err(error) => out.push(CatalogChangeEvent::unread(list, since.into(), title, error.message_source())),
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

/// The changes in `rows`, which come newest first, and whether there are older ones.
fn newest(
    list: &'static str,
    rows: Vec<Rec>,
    decode: fn(&Rec) -> Option<CatalogChange>,
    since: &str,
) -> Vec<CatalogChangeEvent> {
    let (rows, more) = Bounded::of(rows, RECORDED_MAX_CHANGES).into_parts();
    let mut changes: Vec<_> = rows.iter().filter_map(decode).map(CatalogChange::into_event).collect();
    if more {
        let oldest = changes.last().map_or(since, |change| &change.at).to_owned();
        changes.push(CatalogChangeEvent::older_unread(list, list, &oldest, RECORDED_MAX_CHANGES));
    }
    changes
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
        found.into_iter().map(ChangeEvent::from_catalog_change).collect()
    }

    /// A row that every list can decode, `age` minutes before noon.
    fn change(age: usize) -> Rec {
        let at = format!("2026-10-12T{:02}:{:02}:00Z", 11 - age / 60, 59 - age % 60);
        let names = [("s", "shop"), ("n", "thing"), ("t", "orders"), ("kind", "BASE TABLE")];
        let dates = ["at", "created", "altered"].map(|name| (name, at.as_str()));
        Rec::from_values(names.into_iter().chain(dates).map(|(name, value)| (name, value.into())).collect())
    }

    /// What changed before the oldest row of a list that was cut isn't "nothing".
    #[test]
    fn a_list_with_older_changes_says_so_at_the_date_of_the_last_one_it_kept() {
        let rows = |count: usize| Ok((0..count).map(change).collect());
        let gaps = |counts: [usize; 4]| {
            let [tables, routines, triggers, settings] = counts.map(rows);
            let found = events(vec![tables, routines, triggers, version("8.4.3"), settings]);
            let (gaps, changes): (Vec<_>, Vec<_>) =
                found.into_iter().partition(|event| event.kind == EventKind::NotCompared);
            assert_eq!(changes.len(), counts.iter().map(|count| count.min(&300)).sum::<usize>());
            gaps.into_iter()
                .map(|gap| (gap.object.unwrap(), gap.at, gap.detail.unwrap().to_string()))
                .collect::<Vec<_>>()
        };
        assert!(gaps([300; 4]).is_empty());
        let oldest = "2026-10-12T07:00:00Z";
        let said = [
            ("tables", "Only the 300 tables and views that changed last were read."),
            ("routines", "Only the 300 procedures and functions that changed last were read."),
            ("triggers", "Only the 300 newest triggers were read."),
            ("settings", "Only the 300 settings that were set last were read."),
        ];
        let told = gaps([301; 4]);
        let told: Vec<_> = told.iter().map(|(list, at, why)| (list.as_str(), at.as_str(), why.as_str())).collect();
        assert_eq!(told, said.map(|(list, why)| (list, oldest, why)));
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
