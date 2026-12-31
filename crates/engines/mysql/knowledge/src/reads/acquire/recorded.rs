//! Changes MySQL and MariaDB date themselves: a table's CREATE_TIME moves whenever ALTER TABLE rebuilds or changes it
//! (adding an index or a column included), routines and triggers keep when they were created or altered, and MySQL 8
//! records when each setting was last SET, by whichever session. Catalog and performance_schema only.

use crate::catalog::{
    CatalogChange, RECORDED_MAX_CHANGES, RECORDED_ROUTINES_SQL, RECORDED_SETTINGS_SQL, RECORDED_TABLES_SQL,
    RECORDED_TRIGGERS_SQL, SERVER_SETS_SQL, ServerSet, ServerSets, decode_routine_change, decode_setting_change,
    decode_table_change, decode_trigger_change, is_unsure, unknown_settings_reason, unknown_settings_title,
};
use crate::grants::Grants;
use crate::reads::{
    Flavor,
    native::metadata::connection_context,
    session::{Rec, Target, Value, query_with},
    sources,
};
use culprit_model::{
    Bounded, Result, Source,
    catalog::{CatalogChangeEvent, CatalogEventKind},
    coverage::HiddenRows,
    i18n::Message,
    message,
    period::sql_timestamp,
};
use std::collections::HashSet;

/// Changes to the database of `target` since `since`. The session has no default database, so these reads never count as the
/// application's workload where the server keeps no statement text to tell them apart (MySQL 5.7, MariaDB).
pub async fn changes(
    conn: &mut impl crate::reads::session::QueryRead,
    target: Target<'_>,
    since: &str,
) -> Result<Vec<CatalogChangeEvent>> {
    // The session runs in UTC, so TIMESTAMP columns compare and print in UTC.
    let Some(since_utc) = sql_timestamp(since) else { return Ok(Vec::new()) };
    // The server's own name for the database, which somebody may have typed in another case.
    let server = connection_context(conn, target).await?;
    let (names, flavor, version) = (server.names(), server.flavor, server.version.as_str());
    let schema_since = |database: &str| vec![Value::from(database), Value::from(since_utc.as_str())];
    let grants = Grants::read(conn, names.database).await?;
    let hidden = |source: &Source| {
        let rows = HiddenRows::of(source.needs, flavor.platforms(), |right| grants.held(right));
        rows.map(|rows| rows.message(source))
    };
    let rows = query_with(conn, RECORDED_TABLES_SQL, schema_since(names.database)).await?;
    let mut out = newest("tables", rows, decode_table_change, since);
    if let Some(reason) = hidden(&sources::TABLES) {
        let title = message!("provider.mysql.change.unread.tables");
        out.push(CatalogChangeEvent::unread("tables", since.into(), title, reason));
    }
    let mut dated = |list, rows: Result<Vec<Rec>>, decode, hidden: Option<Message>, title: Message| {
        let gap = match rows {
            Ok(rows) => {
                out.extend(newest(list, rows, decode, since));
                hidden
            }
            Err(error) => Some(error.message_source()),
        };
        out.extend(gap.map(|reason| CatalogChangeEvent::unread(list, since.into(), title, reason)));
    };
    let rows = match names.of_programs() {
        Ok(database) => query_with(conn, RECORDED_ROUTINES_SQL, schema_since(database)).await.and_then(|mut rows| {
            names.as_in_the_catalog(&mut rows, &["s"])?;
            Ok(rows)
        }),
        Err(unknown) => Err(unknown),
    };
    dated(
        "routines",
        rows,
        decode_routine_change,
        hidden(&sources::ROUTINES),
        message!("provider.mysql.change.unread.routines"),
    );
    let rows = query_with(conn, RECORDED_TRIGGERS_SQL, schema_since(names.database)).await;
    dated(
        "triggers",
        rows,
        decode_trigger_change,
        hidden(&sources::TRIGGERS),
        message!("provider.mysql.change.unread.triggers"),
    );
    // MySQL 8 dates every runtime SET. In a scan these only date the changes that it saw itself.
    if flavor == Flavor::Mysql && Flavor::Mysql.version_at_least(version, [8, 0, 0]) {
        let rows = query_with(conn, RECORDED_SETTINGS_SQL, vec![Value::from(since_utc.as_str()); 2]).await;
        let unsure = rows.iter().flatten().filter(|row| is_unsure(*row)).map(|row| row.string("n")).collect();
        dated("settings", rows, decode_setting_change, None, message!("provider.mysql.change.unread.settings"));
        date_by_statements(conn, &mut out, unsure, since, &since_utc).await;
    }
    Ok(out)
}

/// Replaces the date of these settings with that of the statement that set the server's value. Without such a statement
/// nothing says that somebody changed it. If one may be missing, that's told once, with the names.
async fn date_by_statements(
    conn: &mut impl crate::reads::session::QueryRead,
    changes: &mut Vec<CatalogChangeEvent>,
    unsure: HashSet<String>,
    since: &str,
    since_utc: &str,
) {
    if unsure.is_empty() {
        return;
    }
    let sets = match query_with(conn, SERVER_SETS_SQL, vec![Value::from(since_utc); 4]).await {
        Ok(rows) => ServerSets::decode(&rows),
        Err(error) => ServerSets::unread(error.message_source()),
    };
    let mut unknown = Vec::new();
    changes.retain_mut(|change| {
        if change.kind != CatalogEventKind::Setting || !unsure.contains(&change.subject) {
            return true;
        }
        match sets.of(&change.subject) {
            ServerSet::At(at) => {
                change.at = at;
                return true;
            }
            ServerSet::NotSeen if sets.gap.is_none() => {}
            ServerSet::NotSeen | ServerSet::AlsoFailed => unknown.push(change.subject.clone()),
        }
        false
    });
    // The settings are the last list. Their new dates can change its order.
    let first = changes.iter().position(|change| change.kind == CatalogEventKind::Setting).unwrap_or(changes.len());
    changes[first..].sort_by(|a, b| b.at.cmp(&a.at));
    if !unknown.is_empty() {
        unknown.sort_unstable();
        let reason = sets.gap.unwrap_or_else(|| unknown_settings_reason("failed"));
        changes.push(CatalogChangeEvent::unread("settings", since.into(), unknown_settings_title(unknown), reason));
    }
}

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

    /// What the server says about itself first.
    fn version(text: &str) -> Result<Vec<Rec>> {
        crate::reads::capture::progress::test_support::bound("2026-10-12T12:00:00Z", text, None, false, 100, false)
            .remove(0)
    }

    fn denied() -> Result<Vec<Rec>> {
        Err(culprit_model::Error::new(ErrorCode::PermissionDenied, "command denied"))
    }

    /// The lists of tables, routines and triggers, the version, and what a server with this version is asked then.
    fn events(replies: Vec<Result<Vec<Rec>>>) -> Vec<ChangeEvent<()>> {
        events_for("GRANT ALL PRIVILEGES ON *.* TO `small`@`localhost`", replies)
    }

    fn events_for(grant: &str, mut replies: Vec<Result<Vec<Rec>>>) -> Vec<ChangeEvent<()>> {
        let version = replies.remove(3);
        let grants = Rec::from_values(vec![("Grants for small@localhost", grant.into())]);
        replies.splice(..0, [version, Ok(vec![grants])]);
        let mut reader = Read::with(replies);
        let found = complete(changes(
            &mut reader,
            crate::reads::native::scheduled_events::test_support::target(),
            "2026-10-11T12:00:00Z",
        ))
        .unwrap();
        assert!(reader.replies.is_empty(), "every scripted read is sent");
        found.into_iter().map(ChangeEvent::from_catalog_change).collect()
    }

    /// A row that every list can decode, `age` minutes before noon.
    fn change(age: usize) -> Rec {
        let at = format!("2026-10-12T{:02}:{:02}:00Z", 11 - age / 60, 59 - age % 60);
        let names = [("s", "shop"), ("n", "thing"), ("t", "orders"), ("kind", "BASE TABLE")];
        let dates = ["at", "created", "altered"].map(|name| (name, at.as_str()));
        let names = names.into_iter().chain([("unsure", "0")]);
        Rec::from_values(names.chain(dates).map(|(name, value)| (name, value.into())).collect())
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
    fn a_login_that_sees_no_procedures_and_no_triggers_is_told_so_instead_of_that_nothing_changed() {
        let nothing = || vec![Ok(vec![]), Ok(vec![]), Ok(vec![]), version("11.8.2-MariaDB")];
        let said = |grant| {
            let found = events_for(grant, nothing());
            assert!(
                found.iter().all(|event| event.kind == EventKind::NotCompared && event.at == "2026-10-11T12:00:00Z")
            );
            let said = |event: ChangeEvent<()>| (event.object.unwrap(), event.detail.unwrap().to_string());
            found.into_iter().map(said).collect::<Vec<_>>()
        };
        let lacks = |list: &str, reads, right| {
            (list.to_owned(), format!("Reading {reads} in full needs {right}, which this login lacks."))
        };
        let routines = lacks("routines", "procedures and functions", "SELECT ON mysql.proc");
        let triggers = lacks("triggers", "triggers", "TRIGGER");
        assert_eq!(said("GRANT SELECT ON `shop`.* TO `small`@`localhost`"), [routines.clone(), triggers]);
        let tables = lacks("tables", "tables", "SELECT");
        assert_eq!(said("GRANT TRIGGER ON `shop`.* TO `small`@`localhost`"), [tables, routines]);
        assert!(said("GRANT SELECT, TRIGGER ON *.* TO `small`@`localhost`").is_empty());

        let unknown = said("a line that nobody can read");
        assert_eq!(unknown.len(), 3);
        assert!(unknown.iter().all(|(_, why)| why.starts_with("Culprit couldn't find out whether this login has ")));
    }

    /// Culprit's own sessions set `sql_mode`, and the server dates that like a change for everybody.
    #[test]
    fn a_setting_that_a_session_has_is_dated_by_the_statement_that_set_it_for_the_server() {
        let row = |fields: &[(&'static str, &str)]| {
            Rec::from_values(fields.iter().map(|(name, value)| (*name, (*value).into())).collect())
        };
        let settings = || {
            let setting = |name, hour: &str, unsure| {
                row(&[("n", name), ("at", format!("2026-10-12T{hour}:00Z").as_str()), ("unsure", unsure)])
            };
            Ok(vec![
                setting("sql_mode", "11:59", "1"),
                setting("net_retry_count", "11:58", "1"),
                setting("max_connections", "11:00", "0"),
                setting("max_connect_errors", "09:00", "0"),
            ])
        };
        let statement = |sql, errors, reaches_back| {
            let fields = [("sql_text", sql), ("at", "2026-10-12T10:00:00Z"), ("runs", "3"), ("errors", errors)];
            row(&[&fields[..], &[("reaches_back", reaches_back)]].concat())
        };
        let found = |statements| {
            let found = events(vec![Ok(vec![]), Ok(vec![]), Ok(vec![]), version("8.4.3"), settings(), statements]);
            let (gaps, dated): (Vec<_>, Vec<_>) =
                found.into_iter().partition(|event| event.kind == EventKind::NotCompared);
            let dated: Vec<_> = dated
                .iter()
                .map(|event| format!("{} {}", event.object.as_deref().unwrap(), &event.at[11..16]))
                .collect();
            let gap = gaps.first().map(|gap| {
                assert_eq!((gap.object.as_deref(), gap.at.as_str()), (Some("settings"), "2026-10-11T12:00:00Z"));
                (gap.title.text().to_string(), gap.detail.as_ref().unwrap().text().to_string())
            });
            assert!(gaps.len() <= 1);
            (dated, gap)
        };
        let global = "SET GLOBAL `net_retry_count` = ?";
        let known = ["max_connections 11:00", "net_retry_count 10:00", "max_connect_errors 09:00"];
        let sure = ["max_connections 11:00", "max_connect_errors 09:00"];
        let (dated, gap) = found(Ok(vec![statement(global, "0", "1")]));
        assert_eq!(dated, known);
        assert_eq!(gap, None, "no statement set sql_mode for the server");
        let told =
            |(dated, gap): (Vec<String>, Option<(String, String)>), expected: &[&str], names: &str, end: &str| {
                assert_eq!(dated, expected);
                let (title, reason) = gap.unwrap();
                assert_eq!(title, format!("Couldn't tell whether or when somebody set {names} for the whole server"));
                assert!(reason.ends_with(end), "{reason}");
            };
        let both = "net_retry_count and sql_mode";
        told(found(Ok(vec![statement(global, "0", "0")])), &known, "sql_mode", "or the server restarted.");
        told(found(Ok(vec![])), &sure, both, "or the server restarted.");
        told(found(denied()), &sure, both, "command denied");
        let one_failed = found(Ok(vec![statement(global, "1", "1")]));
        told(one_failed, &sure, "net_retry_count", "they don't say which run was the last.");
    }

    #[test]
    fn a_server_that_never_dates_its_settings_is_not_asked() {
        for server in ["5.7.44", "11.8.2-MariaDB"] {
            assert!(events(vec![Ok(vec![]), Ok(vec![]), Ok(vec![]), version(server)]).is_empty());
        }
    }
}
