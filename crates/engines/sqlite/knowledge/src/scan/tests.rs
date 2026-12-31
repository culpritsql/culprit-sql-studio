use super::*;
use crate::catalog::{IndexKey, ObjectKind};
use culprit_model::error::DatabaseCode;

fn index(origin: IndexOrigin, without_rowid: bool, bytes: Option<f64>) -> IndexStat {
    let key = IndexKey { ordinal: 0, column: Some("code".into()), column_id: 0, descending: false, collation: None };
    let row = IndexRow {
        table: "orders".into(),
        name: "by_code".into(),
        unique: false,
        origin,
        partial: false,
        keys: vec![key],
    };
    project_index(row, without_rowid, None, bytes)
}

#[test]
fn a_whole_file_that_took_too_long_is_told_apart_from_a_failed_read() {
    let why = |error: Error| whole_file_stopped(&error).render();
    assert_eq!(why(Error::new(ErrorCode::Timeout, "")), "reading every page took longer than its time limit");
    let locked = Error::database(ErrorCode::Timeout, DatabaseFailure::Contention, Some(DatabaseCode::Number(5)));
    let locked = why(locked);
    assert!(locked.starts_with("reading every page stopped (") && locked.contains("(code 5)"), "{locked}");
    assert_eq!(why(Error::new(ErrorCode::QueryFailed, "disk error")), "reading every page stopped (disk error)");
}

#[test]
fn an_index_that_was_not_measured_leaves_the_tables_total_unknown() {
    let measured = index(IndexOrigin::Create, false, Some(4096.0));
    let unmeasured = index(IndexOrigin::Create, false, None);
    // The key of a WITHOUT ROWID table is the table, so nobody measures it apart.
    let key = index(IndexOrigin::PrimaryKey, true, None);
    assert_eq!(size_of(&[]), Some(0.0));
    assert_eq!(size_of(&[measured.clone(), measured.clone(), key]), Some(8192.0));
    assert_eq!(size_of(&[measured, unmeasured]), None);

    let row = SchemaRow {
        kind: ObjectKind::Table,
        name: "orders".into(),
        table: "orders".into(),
        root_page: None,
        without_rowid: Some(false),
        virtual_table: false,
        definition: None,
    };
    let sizes = |data, indexes| {
        let table = table(&row, None, data, indexes, true);
        (table.total_bytes, table.data_bytes, table.index_bytes)
    };
    assert_eq!(sizes(Some(8192.0), Some(4096.0)), (Some(12_288.0), Some(8192.0), Some(4096.0)));
    assert_eq!(sizes(Some(8192.0), None), (None, Some(8192.0), None));
    assert_eq!(sizes(None, Some(0.0)), (None, None, None));
}
