use super::fixture::row;
use super::*;
use crate::catalog::reads::changes::changes;
use crate::catalog::sql::objects as select_sql;
use crate::row::{Val, replace};
use crate::session::scripted::FakeRead;

#[test]
fn catalog_dates_remain_native_local_facts_with_object_generation() {
    let object = MssqlCatalogObject::decode(&row()).unwrap();
    assert_eq!(object.identity.created_without_offset, "2020-01-01T08:00:00.0030000");
    assert_eq!(object.modified_without_offset, "2020-01-01T09:00:00.0070000");
    assert!(object.parent_object_id.is_none());
    for (column, value) in [
        ("object_id", Val::Int(0)),
        ("native_type", Val::Text("unknown".into())),
        ("created_without_offset", Val::Text("2020-01-01T08:00:00Z".into())),
    ] {
        assert!(MssqlCatalogObject::decode(&replace(&row(), &[(column, value)])).is_err());
    }
}
#[tokio::test]
async fn interactive_changes_share_decoding_and_keep_since_values_out_of_sql() {
    let mut reader = FakeRead::new(vec![Ok(vec![row()])]);
    let events = changes(&mut reader, "2020-01-01T06:30:00Z").await.unwrap();
    assert_eq!(events.len(), 1);
    let change = &events[0];
    assert_eq!(change.action, crate::catalog::changes::CatalogChangeAction::Changed);
    assert_eq!(change.qualified_name(), "dbo.orders");
    assert_eq!(change.at, "2020-01-01T07:00:00Z");
    assert_eq!(change.object.identity.created_without_offset, "2020-01-01T08:00:00.0030000");
    assert!(!reader.calls[0].sql.contains("2020-01-01"));
    assert_eq!(reader.calls[0].limit, 301);
    assert!(select_sql(false).contains("created_without_offset"));
    assert!(!select_sql(false).contains("GETUTCDATE"));
    let mut reader = FakeRead::new(vec![]);
    assert!(changes(&mut reader, "invalid").await.unwrap().is_empty());
    assert!(reader.calls.is_empty());
}
