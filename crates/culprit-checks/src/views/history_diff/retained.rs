//! Describe only what the native comparison establishes, within its scan bounds.
use super::{ChangeEvent, EventAction, EventSource, Message, MessageValue, message};
use culprit_protocol::saved_catalog::{CatalogChange, CatalogFamily};

pub fn catalog_change<Identity>(
    family: CatalogFamily,
    change: &CatalogChange,
    (after, until): (&str, &str),
) -> Option<ChangeEvent<Identity>> {
    let subject = family.subject(&change.table, change.object.as_deref())?;
    let title = title(family, change)?;
    let mut event = ChangeEvent::new(family.kind(), EventSource::Scans, &subject, until, title)
        .action(change.rows.action())
        .table(change.table.clone())
        .between(after);
    if let Some(name) = &change.object {
        event = event.object(name);
    }
    Some(if family == CatalogFamily::Statistics { event.minor() } else { event })
}

fn title(family: CatalogFamily, change: &CatalogChange) -> Option<Message> {
    use CatalogFamily::{Columns, Indexes, Statistics, Tables};
    use EventAction::{Changed, Created, Dropped};
    let table = MessageValue::name(&change.table.qualified());
    let object = change.object.as_deref().map(MessageValue::name);
    Some(match (family, change.rows.action()) {
        (Tables, Created) => message!("engine.history.catalog_table_appeared", table = table),
        (Tables, Dropped) => message!("engine.history.catalog_table_disappeared", table = table),
        (Tables, Changed) => message!("engine.history.catalog_table_changed", table = table),
        (Columns, Created) => message!("engine.history.catalog_column_appeared", table = table, object = object?),
        (Columns, Dropped) => message!("engine.history.catalog_column_disappeared", table = table, object = object?),
        (Columns, Changed) => message!("engine.history.catalog_column_changed", table = table, object = object?),
        (Indexes, Created) => message!("engine.history.catalog_index_appeared", table = table, object = object?),
        (Indexes, Dropped) => message!("engine.history.catalog_index_disappeared", table = table, object = object?),
        (Indexes, Changed) => message!("engine.history.catalog_index_changed", table = table, object = object?),
        (Statistics, Changed) => {
            message!("engine.history.catalog_statistics_refreshed", table = table, object = object?)
        }
        (Statistics, _) => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::events::EventTable;
    use culprit_protocol::saved_catalog::ChangedObject;

    #[test]
    fn only_a_statistics_refresh_is_minor_and_does_not_claim_an_exact_time() {
        let after = "2026-10-11T03:00:00Z";
        let until = "2026-10-11T04:00:00Z";
        let change = CatalogChange {
            table: EventTable::new("shop", "orders"),
            object: Some("order_key".into()),
            rows: ChangedObject::Changed { previous: 2, current: 1 },
        };
        for family in [CatalogFamily::Indexes, CatalogFamily::Columns, CatalogFamily::Statistics] {
            let event = catalog_change::<()>(family, &change, (after, until)).unwrap();
            assert_eq!(event.minor, family == CatalogFamily::Statistics);
            assert_eq!(event.after.as_deref(), Some(after));
            assert_eq!(event.at, until);
            assert!(event.title.source().is_some());
        }
        let fresh = CatalogChange { rows: ChangedObject::Appeared { current: 0 }, ..change };
        assert!(catalog_change::<()>(CatalogFamily::Statistics, &fresh, (after, until)).is_none());
    }
}
