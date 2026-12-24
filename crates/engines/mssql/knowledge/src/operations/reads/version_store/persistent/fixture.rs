//! What a server says about its persistent version store.
use crate::row::{NativeRow, Val};

pub fn layout(edition: i64, major: i64, view: i64, column: i64) -> NativeRow {
    NativeRow::of(&[
        ("edition", Val::Int(edition)),
        ("major", Val::Int(major)),
        ("native_view", Val::Int(view)),
        ("adr_column", Val::Int(column)),
    ])
}

pub fn row() -> NativeRow {
    NativeRow::of(&[
        ("pvs_filegroup_id", Val::Int(1)),
        ("persistent_version_store_size_kb", Val::Int(9_007_199_254_740_993)),
        ("online_index_version_store_size_kb", Val::Null),
        ("current_aborted_transaction_count", Val::Int(0)),
        ("oldest_active_transaction_id", Val::Int(9_007_199_254_740_993)),
        ("min_transaction_timestamp", Val::Int(-1)),
        ("offrow_version_cleaner_start_time", Val::Text("2020-01-01T07:58:30.1533333".into())),
        ("offrow_version_cleaner_end_time", Val::Null),
    ])
}
