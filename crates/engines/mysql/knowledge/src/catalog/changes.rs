//! Dated native catalog changes observed in one selected database.

use crate::reads::{ScanRow, row_text};
use culprit_model::{
    catalog::{CatalogChangeEvent, CatalogEventAction, CatalogEventKind},
    events::{EventTable, qualified_subject},
    i18n::{Message, MessageValue},
    message,
    period::epoch,
};
use std::{collections::HashMap, sync::LazyLock};

/// Changes that a scan keeps of each list, the newest first. A read asks for one more, to know whether there are older
/// ones.
pub const RECORDED_MAX_CHANGES: usize = 300;

/// Bind `(database, since_sql_timestamp)`.
pub const RECORDED_TABLES_SQL: &str = "SELECT TABLE_SCHEMA AS s, TABLE_NAME AS n, TABLE_TYPE AS kind,
            DATE_FORMAT(CREATE_TIME, '%Y-%m-%dT%H:%i:%sZ') AS at
       FROM information_schema.TABLES
      WHERE TABLE_SCHEMA = CAST(? AS BINARY) AND CREATE_TIME > ? ORDER BY CREATE_TIME DESC LIMIT 301";

/// Bind `(database, since_sql_timestamp)`.
pub const RECORDED_ROUTINES_SQL: &str = "SELECT ROUTINE_SCHEMA AS s, ROUTINE_NAME AS n, ROUTINE_TYPE AS kind,
            DATE_FORMAT(CREATED, '%Y-%m-%dT%H:%i:%sZ') AS created,
            DATE_FORMAT(LAST_ALTERED, '%Y-%m-%dT%H:%i:%sZ') AS altered
       FROM information_schema.ROUTINES
      WHERE ROUTINE_SCHEMA = CAST(? AS BINARY) AND LAST_ALTERED > ? ORDER BY LAST_ALTERED DESC LIMIT 301";

/// Bind `(database, since_sql_timestamp)`.
pub const RECORDED_TRIGGERS_SQL: &str = "SELECT TRIGGER_NAME AS n, EVENT_OBJECT_SCHEMA AS s, EVENT_OBJECT_TABLE AS t,
            DATE_FORMAT(CREATED, '%Y-%m-%dT%H:%i:%sZ') AS at
       FROM information_schema.TRIGGERS
      WHERE TRIGGER_SCHEMA = CAST(? AS BINARY) AND CREATED > ? ORDER BY CREATED DESC LIMIT 301";

/// Bind `(since_sql_timestamp,)` twice. MySQL 5.7 and MariaDB have no such table.
///
/// MySQL keeps one date for each setting, for the whole server. A session that sets only its own value moves it for
/// everybody. Culprit does that in each session, and so do most drivers. `unsure` says that this may have happened, or that
/// the server took the value from `SET PERSIST` or `SET PERSIST_ONLY` when it started, whenever that ran. The server itself
/// says which settings a session has, so no list of them can go stale here. With its Performance Schema off it doesn't, and
/// then no date is sure.
pub const RECORDED_SETTINGS_SQL: &str = "SELECT i.VARIABLE_NAME AS n,
            DATE_FORMAT(i.SET_TIME, '%Y-%m-%dT%H:%i:%sZ') AS at,
            i.VARIABLE_SOURCE = 'PERSISTED' OR t.THREAD_ID IS NULL
              OR EXISTS (SELECT 1 FROM performance_schema.variables_by_thread v
              WHERE v.THREAD_ID = t.THREAD_ID AND v.VARIABLE_NAME = i.VARIABLE_NAME) AS unsure
       FROM performance_schema.variables_info i
       LEFT JOIN performance_schema.threads t ON t.PROCESSLIST_ID = CONNECTION_ID()
      WHERE i.VARIABLE_SOURCE IN ('DYNAMIC', 'PERSISTED') AND (i.SET_TIME > ? OR i.VARIABLE_SOURCE = 'PERSISTED'
            AND (SELECT NOW() - INTERVAL VARIABLE_VALUE SECOND FROM performance_schema.global_status
                  WHERE VARIABLE_NAME = 'Uptime') > ?)
      ORDER BY i.SET_TIME DESC LIMIT 301";

/// Bind `(since_sql_timestamp,)` four times. The statements that set a value for the whole server, each with its last run,
/// in one pass over the statement statistics. The first row is about all other statements. The flags say what the statistics
/// can't tell: whether they reach back to `since`, had room for every statement, and saw a procedure or an EXECUTE run,
/// whose own statements they never keep. A function, a trigger or an event that sets a value leaves no trace here. The scans
/// still see the new value then, without its time. With 10,000 statements this took 43 to 50 ms.
pub static SERVER_SETS_SQL: LazyLock<String> = LazyLock::new(|| {
    format!(
        "SELECT IF(LAST_SEEN > ? AND (DIGEST_TEXT LIKE 'SET %' OR DIGEST_TEXT LIKE 'EXECUTE SET %')
                 AND (DIGEST_TEXT LIKE '%GLOBAL %' OR DIGEST_TEXT LIKE '%PERSIST %'), DIGEST_TEXT, NULL) AS sql_text,
            DATE_FORMAT(MAX(LAST_SEEN), '%Y-%m-%dT%H:%i:%sZ') AS at,
            SUM(COUNT_STAR) AS runs, SUM(SUM_ERRORS) AS errors,
            MIN(FIRST_SEEN) <= ? AS reaches_back,
            MAX(DIGEST IS NULL AND LAST_SEEN > ?) AS overflowed,
            MAX({unseen} AND LAST_SEEN > ?) AS programs
       FROM performance_schema.events_statements_summary_by_digest
      WHERE COUNT_STAR>0
      GROUP BY sql_text ORDER BY sql_text IS NULL DESC, MAX(LAST_SEEN) DESC LIMIT 1002",
        unseen = crate::digest_text::runs_something_unseen()
    )
});
/// One row less than the statement asks for.
const MAX_SERVER_SETS: usize = 1_001;

pub fn decode_table_change(row: &impl ScanRow) -> Option<CatalogChange> {
    let at = row.text("at")?;
    let schema = row_text(row, "s").ok()?;
    let name = row_text(row, "n").ok()?;
    let kind = if row.string("kind").eq_ignore_ascii_case("VIEW") {
        CatalogChangeKind::View(qualified_subject(&schema, &name))
    } else {
        CatalogChangeKind::Table(EventTable::new(schema, name))
    };
    Some(CatalogChange { kind, at })
}

pub fn decode_routine_change(row: &impl ScanRow) -> Option<CatalogChange> {
    let name = qualified_subject(&row_text(row, "s").ok()?, &row_text(row, "n").ok()?);
    let procedure = row.string("kind").eq_ignore_ascii_case("PROCEDURE");
    let (created, altered) = (row.text("created"), row.text("altered"));
    let new =
        created.as_deref().and_then(epoch).zip(altered.as_deref().and_then(epoch)).is_some_and(|(c, a)| a - c < 2.0);
    let at = altered.or(created)?;
    Some(CatalogChange { kind: CatalogChangeKind::Routine { name, procedure, created: new }, at })
}

pub fn decode_trigger_change(row: &impl ScanRow) -> Option<CatalogChange> {
    let at = row.text("at")?;
    let table = EventTable::new(row_text(row, "s").ok()?, row_text(row, "t").ok()?);
    let name = row_text(row, "n").ok()?;
    Some(CatalogChange { kind: CatalogChangeKind::Trigger { table, name }, at })
}

pub fn decode_setting_change(row: &impl ScanRow) -> Option<CatalogChange> {
    let at = row.text("at")?;
    let name = row.string("n");
    Some(CatalogChange { kind: CatalogChangeKind::Setting(name), at })
}

/// Whether the date of this setting may be another one than that of a change for the whole server.
pub fn is_unsure(row: &impl ScanRow) -> bool {
    row.number("unsure") != Some(0.0)
}

/// What the statements say about the value that a setting has for the whole server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerSet {
    /// The last statement that set it ran then.
    At(String),
    /// A statement that set it also failed at least once, so its last run may have changed nothing.
    AlsoFailed,
    /// No statement set it, as far as they tell.
    NotSeen,
}

/// The statements that set a value for the whole server since some time.
#[derive(Debug)]
pub struct ServerSets {
    last: HashMap<String, ServerSet>,
    /// Why one of them may be missing.
    pub gap: Option<Message>,
}

impl ServerSets {
    pub fn decode(rows: &[impl ScanRow]) -> Self {
        let mut last = HashMap::new();
        // The last statement comes first.
        for row in rows.iter().take(MAX_SERVER_SETS) {
            let Some((sql, at)) = row.text("sql_text").zip(row.text("at")) else { continue };
            let (runs, errors) = (row.number("runs"), row.number("errors"));
            if errors.is_some() && errors == runs {
                continue;
            }
            let set = if errors == Some(0.0) { ServerSet::At(at) } else { ServerSet::AlsoFailed };
            for name in set_for_the_server(&sql) {
                last.entry(name).or_insert_with(|| set.clone());
            }
        }
        let says = |flag| rows.iter().any(|row| row.number(flag) == Some(1.0));
        let why = if !says("reaches_back") {
            Some("since")
        } else if says("overflowed") {
            Some("full")
        } else if says("programs") {
            Some("program")
        } else {
            (rows.len() > MAX_SERVER_SETS).then_some("other")
        };
        Self { last, gap: why.map(unknown_settings_reason) }
    }

    pub fn unread(reason: Message) -> Self {
        Self { last: HashMap::new(), gap: Some(reason) }
    }

    pub fn of(&self, setting: &str) -> ServerSet {
        self.last.get(&setting.to_ascii_lowercase()).cloned().unwrap_or(ServerSet::NotSeen)
    }
}

/// The settings whose value for the whole server a `SET` changes, from its normalized text. `GLOBAL` and `PERSIST` also hold
/// for the settings after them, until another such word. `@@GLOBAL.` holds only for its own. `PERSIST_ONLY` changes nothing
/// before the next start.
fn set_for_the_server(digest_text: &str) -> Vec<String> {
    let mut server = false;
    let mut names = Vec::new();
    for assignment in crate::digest_text::that_ran(digest_text).strip_prefix("SET ").unwrap_or_default().split(" , ") {
        let Some((target, _)) = assignment.split_once(" = ").or_else(|| assignment.split_once(" := ")) else {
            continue;
        };
        let (scope, name) = match target.split(' ').collect::<Vec<_>>()[..] {
            [name] => (server, name),
            [word, name] => {
                server = matches!(word, "GLOBAL" | "PERSIST");
                (server, name)
            }
            ["@@GLOBAL" | "@@PERSIST", ".", name] => (true, name),
            _ => continue,
        };
        if let Some(name) = name.strip_prefix('`').and_then(|name| name.strip_suffix('`')).filter(|_| scope) {
            names.push(name.to_ascii_lowercase());
        }
    }
    names
}

pub enum CatalogChangeKind {
    Table(EventTable),
    View(String),
    Routine { name: String, procedure: bool, created: bool },
    Trigger { name: String, table: EventTable },
    Setting(String),
}

pub struct CatalogChange {
    pub kind: CatalogChangeKind,
    pub at: String,
}

impl CatalogChange {
    pub fn title(&self) -> Message {
        match &self.kind {
            CatalogChangeKind::Table(table) => table_title(&table.qualified(), false),
            CatalogChangeKind::View(name) => table_title(name, true),
            CatalogChangeKind::Routine { name, procedure, created } => routine_title(name, *procedure, *created),
            CatalogChangeKind::Trigger { name, table } => trigger_title(name, &table.qualified()),
            CatalogChangeKind::Setting(name) => setting_title(name),
        }
    }

    pub fn into_event(self) -> CatalogChangeEvent {
        let title = self.title();
        let (kind, action, subject, table) = match self.kind {
            CatalogChangeKind::Table(table) => {
                (CatalogEventKind::Table, CatalogEventAction::Changed, table.qualified(), Some(table))
            }
            CatalogChangeKind::View(name) => (CatalogEventKind::Code, CatalogEventAction::Changed, name, None),
            CatalogChangeKind::Routine { name, created, .. } => {
                let action = if created { CatalogEventAction::Created } else { CatalogEventAction::Changed };
                (CatalogEventKind::Code, action, name, None)
            }
            CatalogChangeKind::Trigger { name, table } => {
                (CatalogEventKind::Code, CatalogEventAction::Created, name, Some(table))
            }
            CatalogChangeKind::Setting(name) => (CatalogEventKind::Setting, CatalogEventAction::Changed, name, None),
        };
        let object = (kind != CatalogEventKind::Table).then(|| subject.clone());
        CatalogChangeEvent { kind, action: Some(action), subject, at: self.at, title, detail: None, table, object }
    }
}

/// A table (or `view`) whose CREATE_TIME moved.
fn table_title(table: &str, view: bool) -> Message {
    if view {
        message!("provider.mysql.change.view", view = table)
    } else {
        message!("provider.mysql.change.table", table = table)
    }
}

/// A stored procedure (or function) that was created (`new`) or altered.
fn routine_title(name: &str, procedure: bool, new: bool) -> Message {
    match (procedure, new) {
        (true, true) => message!("provider.mysql.change.procedure_created", name = name),
        (true, false) => message!("provider.mysql.change.procedure_altered", name = name),
        (false, true) => message!("provider.mysql.change.function_created", name = name),
        (false, false) => message!("provider.mysql.change.function_altered", name = name),
    }
}

fn trigger_title(name: &str, table: &str) -> Message {
    message!("provider.mysql.change.trigger", name = name, table = table)
}

fn setting_title(name: &str) -> Message {
    message!("provider.mysql.change.setting", name = name)
}

/// MySQL dates these settings, but nothing says that the date is that of a change for the whole server.
pub fn unknown_settings_title(settings: Vec<String>) -> Message {
    message!(
        "provider.mysql.change.unknown.settings",
        settings = Message::list(settings.into_iter().map(Message::from).collect())
    )
}

pub fn unknown_settings_reason(why: &'static str) -> Message {
    message!("provider.mysql.change.unknown.statements", why = MessageValue::keyword(why))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::session::{Rec, Value};

    // What a recorded change says, word for word: its messages come from locales/en.json.
    #[test]
    fn recorded_changes_say_what_changed_in_english() {
        assert_eq!(
            table_title("shop.orders", false).render(),
            "Table shop.orders was created or altered (its columns or indexes)"
        );
        assert_eq!(table_title("shop.open_orders", true).render(), "View shop.open_orders was created or altered");
        assert_eq!(routine_title("shop.archive", true, true).render(), "Procedure shop.archive was created");
        assert_eq!(routine_title("shop.archive", true, false).render(), "Procedure shop.archive was altered");
        assert_eq!(routine_title("shop.total", false, true).render(), "Function shop.total was created");
        assert_eq!(routine_title("shop.total", false, false).render(), "Function shop.total was altered");
        assert_eq!(
            trigger_title("orders_audit", "shop.orders").render(),
            "Trigger orders_audit on shop.orders was created"
        );
        assert_eq!(setting_title("max_connections").render(), "max_connections was set");
        assert_eq!(
            unknown_settings_title(vec!["autocommit".into(), "sql_mode".into(), "time_zone".into()]).render(),
            "Couldn't tell whether or when somebody set autocommit, sql_mode and time_zone for the whole server"
        );
    }

    /// Without an order the server picks which rows a limit keeps.
    #[test]
    fn every_list_of_changes_is_read_newest_first_with_one_row_to_spare() {
        for (sql, date) in [
            (RECORDED_TABLES_SQL, "CREATE_TIME"),
            (RECORDED_ROUTINES_SQL, "LAST_ALTERED"),
            (RECORDED_TRIGGERS_SQL, "CREATED"),
            (RECORDED_SETTINGS_SQL, "i.SET_TIME"),
        ] {
            let end = format!("ORDER BY {date} DESC LIMIT {}", RECORDED_MAX_CHANGES + 1);
            assert!(sql.ends_with(&end), "{sql}");
        }
    }

    #[test]
    fn recorded_change_queries_bind_timestamps_as_parameters() {
        for sql in [RECORDED_TABLES_SQL, RECORDED_ROUTINES_SQL, RECORDED_TRIGGERS_SQL] {
            assert_eq!(sql.matches('?').count(), 2, "{sql}");
        }
        assert_eq!(RECORDED_SETTINGS_SQL.matches('?').count(), 2);
        assert_eq!(SERVER_SETS_SQL.matches('?').count(), 4);
    }

    /// The normalized texts of MySQL 8.4, and of 9.7 for a statement that a client prepared.
    #[test]
    fn a_statement_names_the_settings_that_it_sets_for_the_whole_server() {
        for (text, settings) in [
            ("SET GLOBAL `net_retry_count` = ?", &["net_retry_count"][..]),
            ("EXECUTE SET GLOBAL `net_retry_count` = ?", &["net_retry_count"]),
            ("PREPARE SET GLOBAL `net_retry_count` = ?", &[]),
            ("SET GLOBAL `lock_wait_timeout` = ? , `Max_Connections` = ?", &["lock_wait_timeout", "max_connections"]),
            ("SET @@GLOBAL . `sort_buffer_size` = ? , @@SESSION . `join_buffer_size` = ?", &["sort_buffer_size"]),
            ("SET @@PERSIST . `net_write_timeout` = ? , `sql_mode` = ?", &["net_write_timeout"]),
            ("SET PERSIST `wait_timeout` = ?", &["wait_timeout"]),
            (
                "SET GLOBAL `innodb_lock_wait_timeout` = ? , LOCAL `tmp_table_size` = ? , GLOBAL `max_heap_table_size` = ? , \
                 `read_buffer_size` = ?",
                &["innodb_lock_wait_timeout", "max_heap_table_size", "read_buffer_size"],
            ),
            ("SET GLOBAL `read_rnd_buffer_size` = DEFAULT", &["read_rnd_buffer_size"]),
            ("SET PERSIST_ONLY `back_log` = ?", &[]),
            ("SET SESSION `lock_wait_timeout` = ?", &[]),
            ("SET `autocommit` = ?", &[]),
            ("SET GLOBAL TRANSACTION ISOLATION LEVEL READ COMMITTED", &[]),
            ("SELECT @@GLOBAL . `sort_buffer_size` = ?", &[]),
        ] {
            assert_eq!(set_for_the_server(text), settings, "{text}");
        }
    }

    #[test]
    fn the_last_statement_dates_a_setting_unless_it_also_failed() {
        let set = |sql: &str, at: &str, runs: &str, errors: &str| {
            let fields = [("sql_text", sql), ("at", at), ("runs", runs), ("errors", errors), ("reaches_back", "1")];
            Rec::from_values(fields.map(|(name, value)| (name, value.into())).to_vec())
        };
        let (noon, ten) = ("2026-10-12T12:00:00Z", "2026-10-12T10:00:00Z");
        let last = |rows: &[Rec]| {
            let sets = ServerSets::decode(rows);
            assert!(sets.gap.is_none());
            sets.of("Net_Retry_Count")
        };
        let older = || set("SET PERSIST `net_retry_count` = ?", ten, "1", "0");
        let newer = |runs, errors| set("SET GLOBAL `net_retry_count` = ?", noon, runs, errors);
        assert_eq!(last(&[newer("2", "0"), older()]), ServerSet::At(noon.into()));
        assert_eq!(last(&[newer("2", "1"), older()]), ServerSet::AlsoFailed);
        assert_eq!(last(&[newer("2", "2"), older()]), ServerSet::At(ten.into()), "it never worked");
        assert_eq!(last(&[set("SET GLOBAL `sql_mode` = ?", noon, "1", "0")]), ServerSet::NotSeen);
        let without = newer("2", "0").with_fields(&[("errors", Value::Null), ("runs", Value::Null)]);
        assert_eq!(last(&[without]), ServerSet::AlsoFailed, "an answer without the number proves nothing");
    }

    #[test]
    fn statistics_that_may_miss_a_statement_say_why() {
        let others = |[reaches_back, overflowed, programs]: [&str; 3]| {
            Rec::from_values(vec![
                ("sql_text", Value::Null),
                ("reaches_back", reaches_back.into()),
                ("overflowed", overflowed.into()),
                ("programs", programs.into()),
            ])
        };
        let why = |rows: &[Rec]| ServerSets::decode(rows).gap.map(|gap| gap.render());
        let ends = |flags, end: &str| {
            let said = why(&[others(flags)]).unwrap();
            assert!(said.starts_with("MySQL keeps one date for each setting") && said.ends_with(end), "{said}");
        };
        assert_eq!(why(&[others(["1", "0", "0"])]), None);
        ends(["0", "1", "1"], "they are off, were reset, or the server restarted.");
        ends(["1", "1", "1"], "they are full and leave new statements out.");
        ends(["1", "0", "1"], "they leave out what a procedure or an EXECUTE runs, and one of these ran since then.");
        assert_eq!(why(&[]), why(&[others(["0", "0", "0"])]), "a server without them");
        let set = || others(["0", "0", "0"]).with_fields(&[("sql_text", "SET GLOBAL `sql_mode` = ?".into())]);
        assert_eq!(why(&[others(["1", "0", "0"]), set()]), None, "the first statement is older than the last ones");
        let many = |count| {
            let sets = (0..count).map(|_| set());
            std::iter::once(others(["1", "0", "0"])).chain(sets).collect::<Vec<_>>()
        };
        assert_eq!(why(&many(1_000)), None);
        assert!(why(&many(1_001)).unwrap().ends_with("there are too many to read them all."));
        assert!(SERVER_SETS_SQL.ends_with("DESC LIMIT 1002"), "one row to spare");
    }

    /// A new `SET` in Culprit's own sessions needs no entry in a list.
    #[test]
    fn the_server_says_which_settings_a_session_has() {
        let of = |value: Value| is_unsure(&Rec::from_values(vec![("unsure", value)]));
        assert!(of("1".into()) && !of("0".into()));
        assert!(of(Value::Null), "an answer without it proves nothing");
        for part in ["variables_by_thread", "PROCESSLIST_ID = CONNECTION_ID()", "t.THREAD_ID IS NULL"] {
            assert!(RECORDED_SETTINGS_SQL.contains(part), "{part}");
        }
    }

    #[test]
    fn incomplete_native_names_cannot_create_unqualified_or_lossy_catalog_events() {
        let row = Rec::from_values(vec![
            ("s", "sales".into()),
            ("n", "orders".into()),
            ("t", "orders".into()),
            ("kind", "BASE TABLE".into()),
            ("at", "2026-01-01T00:00:00Z".into()),
        ]);
        assert!(decode_table_change(&row).is_some());
        assert!(decode_table_change(&row.with_fields(&[("s", Value::Null)])).is_none());
        assert!(decode_table_change(&row.with_fields(&[("n", "".into())])).is_none());
        assert!(decode_trigger_change(&row.with_fields(&[("t", Value::Bytes(vec![0xff]))])).is_none());
        assert!(decode_trigger_change(&row.with_fields(&[("n", Value::Null)])).is_none());
        let routine = row.with_fields(&[("altered", "2026-01-01T00:00:00Z".into()), ("kind", "PROCEDURE".into())]);
        assert!(decode_routine_change(&routine).is_some());
        assert!(decode_routine_change(&routine.with_fields(&[("s", Value::Null)])).is_none());
    }

    #[test]
    fn native_mysql_tables_and_triggers_keep_the_original_identifier_components() {
        use culprit_model::events::ChangeEvent;

        let at = "2026-01-01T00:00:00Z";
        let table_event = |schema: &str, name: &str| {
            let row = Rec::from_values(vec![
                ("s", schema.into()),
                ("n", name.into()),
                ("kind", "BASE TABLE".into()),
                ("at", at.into()),
            ]);
            ChangeEvent::<()>::from_catalog_change(decode_table_change(&row).unwrap().into_event())
        };
        let sales = table_event("sales", "eu.orders");
        let eu = table_event("sales.eu", "orders");
        assert_ne!(sales.id, eu.id);
        assert_ne!(sales.title.text(), eu.title.text());
        let trigger = Rec::from_values(vec![
            ("s", "sales".into()),
            ("t", "eu.orders".into()),
            ("n", "audit.added".into()),
            ("at", at.into()),
        ]);
        let event = ChangeEvent::<()>::from_catalog_change(decode_trigger_change(&trigger).unwrap().into_event());
        assert_eq!(event.object.as_deref(), Some("audit.added"));
        assert_eq!(event.table, Some(EventTable::new("sales", "eu.orders")));
        assert_eq!(event.table, sales.table);
        assert_ne!(event.table, eu.table);
    }

    #[test]
    fn catalog_changes_map_every_mysql_kind_to_event_fields() {
        let at = "2026-01-01T00:00:00Z";
        let event = |kind| CatalogChange { kind, at: at.into() }.into_event();

        let table = event(CatalogChangeKind::Table(EventTable::new("shop", "orders")));
        assert_eq!(table.kind, CatalogEventKind::Table);
        assert_eq!(table.action, Some(CatalogEventAction::Changed));
        assert_eq!(table.subject, "shop.orders");
        assert_eq!(table.at, at);
        assert_eq!(table.table, Some(EventTable::new("shop", "orders")));
        assert_eq!(table.object, None);
        assert_eq!(table.detail, None);

        let view = event(CatalogChangeKind::View("shop.open_orders".into()));
        assert_eq!(view.kind, CatalogEventKind::Code);
        assert_eq!(view.action, Some(CatalogEventAction::Changed));
        assert_eq!(view.table, None);
        assert_eq!(view.object.as_deref(), Some("shop.open_orders"));

        let created_proc =
            event(CatalogChangeKind::Routine { name: "shop.archive".into(), procedure: true, created: true });
        assert_eq!(created_proc.kind, CatalogEventKind::Code);
        assert_eq!(created_proc.action, Some(CatalogEventAction::Created));
        assert_eq!(created_proc.table, None);
        assert_eq!(created_proc.object.as_deref(), Some("shop.archive"));

        let altered_fn =
            event(CatalogChangeKind::Routine { name: "shop.total".into(), procedure: false, created: false });
        assert_eq!(altered_fn.kind, CatalogEventKind::Code);
        assert_eq!(altered_fn.action, Some(CatalogEventAction::Changed));
        assert_eq!(altered_fn.table, None);
        assert_eq!(altered_fn.object.as_deref(), Some("shop.total"));

        let trigger =
            event(CatalogChangeKind::Trigger { table: EventTable::new("shop", "orders"), name: "orders_audit".into() });
        assert_eq!(trigger.kind, CatalogEventKind::Code);
        assert_eq!(trigger.action, Some(CatalogEventAction::Created));
        assert_eq!(trigger.table, Some(EventTable::new("shop", "orders")));
        assert_eq!(trigger.object.as_deref(), Some("orders_audit"));

        let setting = event(CatalogChangeKind::Setting("max_connections".into()));
        assert_eq!(setting.kind, CatalogEventKind::Setting);
        assert_eq!(setting.action, Some(CatalogEventAction::Changed));
        assert_eq!(setting.table, None);
        assert_eq!(setting.object.as_deref(), Some("max_connections"));
    }
}
