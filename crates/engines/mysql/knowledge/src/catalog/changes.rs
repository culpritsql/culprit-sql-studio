//! Dated native catalog changes observed in one selected database.

use culprit_model::{
    catalog::{CatalogChangeEvent, CatalogEventAction, CatalogEventKind},
    i18n::Message,
    message,
};

pub enum CatalogChangeKind {
    Table,
    View,
    Routine { procedure: bool, created: bool },
    Trigger { table: String },
    Setting,
}

pub struct CatalogChange {
    pub kind: CatalogChangeKind,
    pub name: String,
    pub at: String,
}

impl CatalogChange {
    pub fn title(&self) -> Message {
        match &self.kind {
            CatalogChangeKind::Table => table_title(&self.name, false),
            CatalogChangeKind::View => table_title(&self.name, true),
            CatalogChangeKind::Routine { procedure, created } => routine_title(&self.name, *procedure, *created),
            CatalogChangeKind::Trigger { table } => trigger_title(&self.name, table),
            CatalogChangeKind::Setting => setting_title(&self.name),
        }
    }

    pub fn into_event(self) -> CatalogChangeEvent {
        let title = self.title();
        let subject = self.name;
        let (kind, action, table, object) = match self.kind {
            CatalogChangeKind::Table => {
                (CatalogEventKind::Table, CatalogEventAction::Changed, Some(subject.clone()), None)
            }
            CatalogChangeKind::View => {
                (CatalogEventKind::Code, CatalogEventAction::Changed, None, Some(subject.clone()))
            }
            CatalogChangeKind::Routine { created, .. } => {
                let action = if created { CatalogEventAction::Created } else { CatalogEventAction::Changed };
                (CatalogEventKind::Code, action, None, Some(subject.clone()))
            }
            CatalogChangeKind::Trigger { table } => {
                (CatalogEventKind::Code, CatalogEventAction::Created, Some(table), Some(subject.clone()))
            }
            CatalogChangeKind::Setting => {
                (CatalogEventKind::Setting, CatalogEventAction::Changed, None, Some(subject.clone()))
            }
        };
        CatalogChangeEvent { kind, action, subject, at: self.at, title, detail: None, table, object }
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

    #[test]
    fn catalog_changes_map_every_mysql_kind_to_event_fields() {
        let at = "2026-01-01T00:00:00Z";
        let event = |kind, name: &str| CatalogChange { kind, name: name.into(), at: at.into() }.into_event();

        let table = event(CatalogChangeKind::Table, "shop.orders");
        assert_eq!(table.kind, CatalogEventKind::Table);
        assert_eq!(table.action, CatalogEventAction::Changed);
        assert_eq!(table.subject, "shop.orders");
        assert_eq!(table.at, at);
        assert_eq!(table.table.as_deref(), Some("shop.orders"));
        assert_eq!(table.object, None);
        assert_eq!(table.detail, None);

        let view = event(CatalogChangeKind::View, "shop.open_orders");
        assert_eq!(view.kind, CatalogEventKind::Code);
        assert_eq!(view.action, CatalogEventAction::Changed);
        assert_eq!(view.table, None);
        assert_eq!(view.object.as_deref(), Some("shop.open_orders"));

        let created_proc = event(CatalogChangeKind::Routine { procedure: true, created: true }, "shop.archive");
        assert_eq!(created_proc.kind, CatalogEventKind::Code);
        assert_eq!(created_proc.action, CatalogEventAction::Created);
        assert_eq!(created_proc.table, None);
        assert_eq!(created_proc.object.as_deref(), Some("shop.archive"));

        let altered_fn = event(CatalogChangeKind::Routine { procedure: false, created: false }, "shop.total");
        assert_eq!(altered_fn.kind, CatalogEventKind::Code);
        assert_eq!(altered_fn.action, CatalogEventAction::Changed);
        assert_eq!(altered_fn.table, None);
        assert_eq!(altered_fn.object.as_deref(), Some("shop.total"));

        let trigger = event(CatalogChangeKind::Trigger { table: "shop.orders".into() }, "orders_audit");
        assert_eq!(trigger.kind, CatalogEventKind::Code);
        assert_eq!(trigger.action, CatalogEventAction::Created);
        assert_eq!(trigger.table.as_deref(), Some("shop.orders"));
        assert_eq!(trigger.object.as_deref(), Some("orders_audit"));

        let setting = event(CatalogChangeKind::Setting, "max_connections");
        assert_eq!(setting.kind, CatalogEventKind::Setting);
        assert_eq!(setting.action, CatalogEventAction::Changed);
        assert_eq!(setting.table, None);
        assert_eq!(setting.object.as_deref(), Some("max_connections"));
    }
}
