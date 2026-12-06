//! Dated native catalog changes observed in one selected database.

use culprit_model::{i18n::Message, message};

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
}
