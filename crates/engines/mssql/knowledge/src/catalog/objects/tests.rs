use super::fixture::row;
use super::*;
use crate::catalog::reads::changes::changes;
use crate::catalog::sql::{CatalogWindow, ObjectSelection, objects as select_sql};
use crate::row::{Val, replace};
use crate::session::scripted::FakeRead;

const DATED: [(&str, &str); 2] = [("created", "2020-01-01T06:00:00Z"), ("modified", "2020-01-01T07:00:00Z")];

/// The question what changed since an earlier scan also asks for both times in UTC. The list of all objects doesn't.
fn changed_row() -> NativeRow {
    let row = row();
    let listed = row.columns().map(|(name, value)| (name, value.clone()));
    NativeRow::new(listed.chain(DATED.map(|(name, at)| (name, Val::Text(at.into())))))
}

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
    let mut reader = FakeRead::new(vec![Ok(vec![changed_row()])]);
    let events = changes(&mut reader, "2020-01-01T06:30:00Z").await.unwrap();
    assert_eq!(events.len(), 1);
    let change = &events[0];
    assert_eq!(change.action, Some(culprit_model::catalog::CatalogEventAction::Changed));
    assert_eq!(change.subject, "dbo.orders");
    assert_eq!(change.at, "2020-01-01T07:00:00Z");
    assert!(!reader.calls[0].sql.contains("2020-01-01"));
    assert!(DATED.iter().all(|(name, _)| reader.calls[0].sql.contains(&format!(" AS {name}"))));
    assert_eq!(reader.calls[0].limit, 301);
    let all = select_sql(ObjectSelection::All(CatalogWindow::Between));
    assert!(all.contains("created_without_offset") && !all.contains("GETUTCDATE"));
    assert_eq!(reader.calls[0].parameters[0], crate::sql_parameter::SqlParameter::Integer(301));
    let mut reader = FakeRead::new(vec![]);
    assert!(changes(&mut reader, "invalid").await.unwrap().is_empty());
    assert!(reader.calls.is_empty());
}

/// What changed before the oldest object of a list that was cut isn't "nothing".
#[tokio::test]
async fn a_list_with_older_changes_says_so_at_the_date_of_the_last_one_it_kept() {
    use culprit_model::catalog::CatalogEventKind::NotCompared;
    for (rows, told) in [(300, false), (301, true)] {
        let mut reader = FakeRead::new(vec![Ok(vec![changed_row(); rows])]);
        let mut events = changes(&mut reader, "2020-01-01T06:30:00Z").await.unwrap();
        let last = events.pop().unwrap();
        assert_eq!((last.kind == NotCompared, events.len()), (told, if told { 300 } else { 299 }));
        assert_eq!(
            (last.at.as_str(), last.subject.as_str()),
            ("2020-01-01T07:00:00Z", ["dbo.orders", "tables"][usize::from(told)])
        );
        let why = "Only the 300 tables, views, procedures, functions and triggers that changed last were read.";
        assert_eq!(last.detail.map(|detail| detail.render()), told.then(|| why.to_owned()));
    }
}
