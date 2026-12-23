//! Dated changes from sys.objects using the reader's existing current-offset UTC estimate.
use super::objects::MssqlCatalogObject;
use crate::row::{NativeRow, text};
use culprit_model::{
    Result,
    catalog::{CatalogChangeEvent, CatalogEventAction, CatalogEventKind},
    events::{EventTable, qualified_subject},
    i18n::Message,
    message,
    period::epoch,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogChangeAction {
    Created,
    Changed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogChangeKind {
    Table,
    Trigger { table: Option<EventTable> },
    Code,
}

pub struct CatalogChange {
    pub object: MssqlCatalogObject,
    pub at: String,
    pub action: CatalogChangeAction,
}

impl CatalogChange {
    pub fn from_row(row: &NativeRow, since: f64) -> Result<impl Iterator<Item = Self>> {
        let object = MssqlCatalogObject::decode(row)?;
        let created = text(row, "created")?;
        let modified = text(row, "modified")?;
        let new = epoch(&created).filter(|time| *time > since);
        // A newly created object can report its creation as its last alteration too.
        const CREATION_TOLERANCE_SECONDS: f64 = 2.0;
        let altered =
            epoch(&modified).is_some_and(|time| new.is_none_or(|created| time > created + CREATION_TOLERANCE_SECONDS));
        let created = new.map(|_| Self { object: object.clone(), at: created, action: CatalogChangeAction::Created });
        let modified = altered.then_some(Self { object, at: modified, action: CatalogChangeAction::Changed });
        Ok(created.into_iter().chain(modified))
    }

    pub fn kind(&self) -> CatalogChangeKind {
        match self.object.native_type.as_str() {
            "U" => CatalogChangeKind::Table,
            "TR" => CatalogChangeKind::Trigger { table: self.parent_table() },
            _ => CatalogChangeKind::Code,
        }
    }

    pub fn qualified_name(&self) -> String {
        qualified_subject(&self.object.schema, &self.object.name)
    }
    pub fn parent_table(&self) -> Option<EventTable> {
        self.object
            .parent_schema
            .as_ref()
            .zip(self.object.parent_name.as_ref())
            .map(|(schema, name)| EventTable::new(schema, name))
    }
    pub fn title(&self) -> Message {
        self.describe(&self.qualified_name(), &self.kind())
    }

    fn describe(&self, subject: &str, kind: &CatalogChangeKind) -> Message {
        let parent = match kind {
            CatalogChangeKind::Trigger { table } => table.as_ref().map(EventTable::qualified),
            _ => None,
        };
        self.action.title(&self.object.native_type, &self.object.name, subject, parent.as_deref())
    }

    pub fn into_event(self) -> CatalogChangeEvent {
        let subject = self.qualified_name();
        let kind = self.kind();
        let title = self.describe(&subject, &kind);
        let action = match self.action {
            CatalogChangeAction::Created => CatalogEventAction::Created,
            CatalogChangeAction::Changed => CatalogEventAction::Changed,
        };
        let (kind, table, object) = match kind {
            CatalogChangeKind::Table => {
                let table = EventTable::new(self.object.schema, self.object.name);
                (CatalogEventKind::Table, Some(table), None)
            }
            CatalogChangeKind::Trigger { table } => (CatalogEventKind::Code, table, Some(self.object.name)),
            CatalogChangeKind::Code => (CatalogEventKind::Code, None, Some(subject.clone())),
        };
        CatalogChangeEvent { kind, action: Some(action), subject, at: self.at, title, detail: None, table, object }
    }
}
impl CatalogChangeAction {
    /// How a change to an object reads: `kind` is its sys.objects type, `parent` the table a trigger is on.
    pub fn title(self, kind: &str, name: &str, qualified: &str, parent: Option<&str>) -> Message {
        let created = self == Self::Created;
        match (kind, parent) {
            ("U", _) if created => message!("provider.mssql.change.table.created", name = qualified),
            ("U", _) => message!("provider.mssql.change.table.altered", name = qualified),
            ("V", _) if created => message!("provider.mssql.change.view.created", name = qualified),
            ("V", _) => message!("provider.mssql.change.view.altered", name = qualified),
            ("P", _) if created => message!("provider.mssql.change.procedure.created", name = qualified),
            ("P", _) => message!("provider.mssql.change.procedure.altered", name = qualified),
            ("TR", Some(table)) if created => {
                message!("provider.mssql.change.trigger_on.created", name = name, table = table)
            }
            ("TR", Some(table)) => message!("provider.mssql.change.trigger_on.altered", name = name, table = table),
            ("TR", None) if created => message!("provider.mssql.change.trigger.created", name = qualified),
            ("TR", None) => message!("provider.mssql.change.trigger.altered", name = qualified),
            _ if created => message!("provider.mssql.change.function.created", name = qualified),
            _ => message!("provider.mssql.change.function.altered", name = qualified),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(native_type: &str, parent: Option<(&str, &str)>) -> CatalogChange {
        CatalogChange {
            object: MssqlCatalogObject {
                identity: culprit_mssql_portable::plan::MssqlObjectIdentity {
                    database_id: 5,
                    object_id: 42,
                    created_without_offset: "2026-01-01T00:00:00".into(),
                },
                schema: "sales".into(),
                name: "obj".into(),
                native_type: native_type.into(),
                modified_without_offset: "2026-01-01T00:00:00".into(),
                parent_object_id: parent.map(|_| 7),
                parent_schema: parent.map(|(s, _)| s.into()),
                parent_name: parent.map(|(_, t)| t.into()),
            },
            at: "2026-01-01T00:00:00Z".into(),
            action: CatalogChangeAction::Changed,
        }
    }

    #[test]
    fn sys_objects_type_codes_classify_tables_triggers_and_code() {
        assert_eq!(change("U", None).kind(), CatalogChangeKind::Table);
        assert_eq!(
            change("TR", Some(("sales", "orders"))).kind(),
            CatalogChangeKind::Trigger { table: Some(EventTable::new("sales", "orders")) }
        );
        assert_eq!(change("TR", None).kind(), CatalogChangeKind::Trigger { table: None });
        assert_eq!(change("P", None).kind(), CatalogChangeKind::Code);
        assert_eq!(change("V", None).kind(), CatalogChangeKind::Code);
        assert_eq!(change("FN", None).kind(), CatalogChangeKind::Code);
    }

    #[test]
    fn native_table_events_distinguish_dots_in_schema_from_dots_in_name() {
        let event = |schema: &str, name: &str| {
            let mut table = change("U", None);
            table.object.schema = schema.into();
            table.object.name = name.into();
            culprit_model::events::ChangeEvent::<()>::from_catalog_change(table.into_event())
        };

        let dotted_schema = event("sales.eu", "orders");
        let dotted_table = event("sales", "eu.orders");
        assert_ne!(dotted_schema.id, dotted_table.id);
        assert_ne!(dotted_schema.title.text(), dotted_table.title.text());
        assert_eq!(dotted_schema.table, Some(EventTable::new("sales.eu", "orders")));
        assert_eq!(dotted_table.table, Some(EventTable::new("sales", "eu.orders")));
    }

    #[test]
    fn catalog_changes_map_mssql_objects_and_actions_to_event_fields() {
        let mut table_created = change("U", None);
        table_created.action = CatalogChangeAction::Created;
        let event = table_created.into_event();
        assert_eq!(event.kind, CatalogEventKind::Table);
        assert_eq!(event.action, Some(CatalogEventAction::Created));
        assert_eq!(event.subject, "sales.obj");
        assert_eq!(event.table, Some(EventTable::new("sales", "obj")));
        assert_eq!(event.object, None);
        assert_eq!(event.detail, None);

        let trigger_with_parent = change("TR", Some(("sales", "orders"))).into_event();
        assert_eq!(trigger_with_parent.kind, CatalogEventKind::Code);
        assert_eq!(trigger_with_parent.action, Some(CatalogEventAction::Changed));
        assert_eq!(trigger_with_parent.table, Some(EventTable::new("sales", "orders")));
        assert_eq!(trigger_with_parent.subject, "sales.obj");
        assert_eq!(trigger_with_parent.object.as_deref(), Some("obj"));

        let trigger_without_parent = change("TR", None).into_event();
        assert_eq!(trigger_without_parent.kind, CatalogEventKind::Code);
        assert_eq!(trigger_without_parent.action, Some(CatalogEventAction::Changed));
        assert_eq!(trigger_without_parent.table, None);
        assert_eq!(trigger_without_parent.subject, "sales.obj");
        assert_eq!(trigger_without_parent.object.as_deref(), Some("obj"));

        let proc_event = change("P", None).into_event();
        assert_eq!(proc_event.kind, CatalogEventKind::Code);
        assert_eq!(proc_event.action, Some(CatalogEventAction::Changed));
        assert_eq!(proc_event.table, None);
        assert_eq!(proc_event.object.as_deref(), Some("sales.obj"));
    }
}
