pub(crate) use super::fixture::row;
use super::*;
use crate::{
    resources::test_support::{FakeRead, replace},
    value::Val,
};
use culprit_mssql_knowledge::catalog::foreign_keys::MssqlForeignKey;

#[tokio::test]
async fn native_column_pairs_preserve_names_and_order_through_app_and_export_projections() {
    let native = MssqlForeignKey::decode(&row()).unwrap();
    assert_eq!(native.columns[0].parent_column, "parent\u{1f}key");
    assert_eq!(native.columns[0].parent_column_id, 2);
    assert_eq!(native.columns[1].parent_column_id, 1);
    assert!(native.disabled && !native.trusted);
    assert_eq!(native.schema, "archive");
    assert!(native.is_valid());
    let mut reader = FakeRead::new(vec![Ok(vec![row()])]);
    let app = application(&mut reader).await.unwrap().pop().unwrap();
    assert_eq!(app.schema, "dbo");
    assert_eq!(app.columns, vec!["parent\u{1f}key", "second"]);
    assert_eq!(app.ref_columns, vec!["first", "other"]);
    assert_eq!(app.delete_rule.as_deref(), Some("CASCADE"));
    assert_eq!(reader.calls.len(), 1);
    assert!(reader.calls[0].sql.contains("FOR JSON PATH"));
}

#[test]
fn unknown_actions_missing_flags_and_invalid_column_membership_never_become_defaults() {
    for change in [
        ("delete_action", Val::Int(99)),
        ("is_disabled", Val::Null),
        ("column_pairs", Val::Text("[]".into())),
        ("column_pairs", Val::Text("null".into())),
        ("created_without_offset", Val::Text("2026-11-10T07:00:00Z".into())),
    ] {
        assert!(MssqlForeignKey::decode(&replace(&row(), &[change])).is_err());
    }
    let mut native = MssqlForeignKey::decode(&row()).unwrap();
    native.columns[1].parent_column_id = native.columns[0].parent_column_id;
    assert!(!native.is_valid());
    native.columns[1].parent_column_id = 1;
    native.columns[1].ordinal = 1;
    assert!(!native.is_valid());
    let mut foreign_parent = MssqlForeignKey::decode(&row()).unwrap();
    foreign_parent.parent.database_id += 1;
    assert!(!foreign_parent.is_valid());
}
