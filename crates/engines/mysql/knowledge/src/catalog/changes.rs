//! Dated native catalog changes observed in one selected database.

use crate::reads::{ScanRow, row_text};
use culprit_model::{
    catalog::{CatalogChangeEvent, CatalogEventAction, CatalogEventKind},
    events::{EventTable, qualified_subject},
    i18n::Message,
    message,
    period::epoch,
};

/// Changes that a scan keeps of each list, the newest first. A read asks for one more, to know whether there are older
/// ones.
pub const RECORDED_MAX_CHANGES: usize = 300;

/// Bind `(database, since_sql_timestamp)`.
pub const RECORDED_TABLES_SQL: &str = "SELECT TABLE_SCHEMA AS s, TABLE_NAME AS n, TABLE_TYPE AS kind,
            DATE_FORMAT(CREATE_TIME, '%Y-%m-%dT%H:%i:%sZ') AS at
       FROM information_schema.TABLES
      WHERE TABLE_SCHEMA = ? AND CREATE_TIME > ? ORDER BY CREATE_TIME DESC LIMIT 301";

/// Bind `(database, since_sql_timestamp)`.
pub const RECORDED_ROUTINES_SQL: &str = "SELECT ROUTINE_SCHEMA AS s, ROUTINE_NAME AS n, ROUTINE_TYPE AS kind,
            DATE_FORMAT(CREATED, '%Y-%m-%dT%H:%i:%sZ') AS created,
            DATE_FORMAT(LAST_ALTERED, '%Y-%m-%dT%H:%i:%sZ') AS altered
       FROM information_schema.ROUTINES
      WHERE ROUTINE_SCHEMA = ? AND LAST_ALTERED > ? ORDER BY LAST_ALTERED DESC LIMIT 301";

/// Bind `(database, since_sql_timestamp)`.
pub const RECORDED_TRIGGERS_SQL: &str = "SELECT TRIGGER_NAME AS n, EVENT_OBJECT_SCHEMA AS s, EVENT_OBJECT_TABLE AS t,
            DATE_FORMAT(CREATED, '%Y-%m-%dT%H:%i:%sZ') AS at
       FROM information_schema.TRIGGERS
      WHERE TRIGGER_SCHEMA = ? AND CREATED > ? ORDER BY CREATED DESC LIMIT 301";

/// Bind `(since_sql_timestamp,)`. MySQL 5.7 and MariaDB have no such table.
pub const RECORDED_SETTINGS_SQL: &str = "SELECT VARIABLE_NAME AS n, DATE_FORMAT(SET_TIME, '%Y-%m-%dT%H:%i:%sZ') AS at
       FROM performance_schema.variables_info
      WHERE VARIABLE_SOURCE IN ('DYNAMIC', 'PERSISTED') AND SET_TIME > ?
      ORDER BY SET_TIME DESC LIMIT 301";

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

#[cfg(test)]
mod tests {
    use super::*;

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
    }

    /// Without an order the server picks which rows a limit keeps.
    #[test]
    fn every_list_of_changes_is_read_newest_first_with_one_row_to_spare() {
        for (sql, date) in [
            (RECORDED_TABLES_SQL, "CREATE_TIME"),
            (RECORDED_ROUTINES_SQL, "LAST_ALTERED"),
            (RECORDED_TRIGGERS_SQL, "CREATED"),
            (RECORDED_SETTINGS_SQL, "SET_TIME"),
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
        assert_eq!(RECORDED_SETTINGS_SQL.matches('?').count(), 1);
    }

    #[test]
    fn incomplete_native_names_cannot_create_unqualified_or_lossy_catalog_events() {
        use crate::reads::session::{Rec, Value};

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
        use crate::reads::session::Rec;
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
