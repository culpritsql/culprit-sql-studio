use crate::row::{NativeRow, Val, replace};

pub fn space_row() -> NativeRow {
    NativeRow::of(&[
        ("row_kind", Val::Int(0)),
        ("observed_at", Val::Text("2020-01-01T06:02:00.5Z".into())),
        ("database_name", Val::Text("sample".into())),
        ("native_id", Val::Int(1)),
        ("name", Val::Text("PRIMARY".into())),
        ("total", Val::Int(1000)),
        ("used", Val::Int(100)),
        ("max_bytes", Val::Null),
        ("can_grow", Val::Int(1)),
        ("reuse_wait", Val::Text("NOTHING".into())),
        ("users", Val::Int(50)),
        ("internals", Val::Null),
        ("versions", Val::Int(50)),
    ])
}

/// Tempdb has one sum for all of its files, without a name.
pub fn temp_space_row() -> NativeRow {
    replace(&space_row(), &[("database_name", Val::Null), ("name", Val::Null)])
}

/// The sums of the only filegroup with its data file, and the log file.
pub fn files(database: &str, id: i64) -> Vec<NativeRow> {
    let here = [("database_name", Val::Text(database.into())), ("database_id", Val::Int(id))];
    let data = replace(&file_row(), &here);
    let log = replace(
        &data,
        &[
            ("native_id", Val::Int(2)),
            ("name", Val::Text(format!("{database}-log"))),
            ("file_type", Val::Int(1)),
            ("file_type_desc", Val::Text("LOG".into())),
            ("data_space_id", Val::Int(0)),
            ("filegroup_read_only", Val::Null),
            ("size_pages", Val::Int(32)),
            ("used_pages", Val::Null),
        ],
    );
    vec![replace(&space_row(), &here), data, log]
}

pub fn sequence_row() -> NativeRow {
    NativeRow::of(&[
        ("native_id", Val::Text("identity:123:1".into())),
        ("name", Val::Text("dbo.items.id".into())),
        ("table_name", Val::Text("dbo.items".into())),
        ("current_value", Val::Text("9007199254740993".into())),
        ("step", Val::Text("1".into())),
        ("min_value", Val::Text("1".into())),
        ("max_value", Val::Text("9223372036854775807".into())),
        ("cycles", Val::Int(0)),
        (crate::catalog::sql::ALL_SEQUENCES, Val::Int(1)),
    ])
}

pub fn temp_log_layout_row() -> NativeRow {
    NativeRow::of(&[
        ("edition", Val::Int(3)),
        ("major", Val::Int(16)),
        ("database_id", Val::Int(2)),
        ("metadata_visible", Val::Int(1)),
        ("log_permission", Val::Int(1)),
        ("usage_columns", Val::Int(3)),
        ("file_columns", Val::Int(4)),
        ("reuse_columns", Val::Int(1)),
    ])
}

pub fn temp_log_row() -> NativeRow {
    let row = replace(
        &space_row(),
        &[
            ("database_name", Val::Null),
            ("name", Val::Text("tempdb".into())),
            ("total", Val::Int(9_007_199_254_740_993)),
            ("used", Val::Int(0)),
            ("reuse_wait", Val::Text("ACTIVE_TRANSACTION".into())),
        ],
    );
    let mut columns = row.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    columns.push(("database_id", Val::Int(2)));
    NativeRow::of(&columns)
}

pub fn file_row() -> NativeRow {
    NativeRow::of(&[
        ("row_kind", Val::Int(1)),
        ("observed_at", Val::Text("2020-01-01T06:02:00.5Z".into())),
        ("database_name", Val::Text("sample".into())),
        ("database_id", Val::Int(5)),
        ("native_id", Val::Int(1)),
        ("file_guid", Val::Null),
        ("file_type", Val::Int(0)),
        ("file_type_desc", Val::Text("ROWS".into())),
        ("file_state", Val::Int(0)),
        ("file_state_desc", Val::Text("ONLINE".into())),
        ("data_space_id", Val::Int(1)),
        ("name", Val::Text("sample-data".into())),
        ("size_pages", Val::Int(128)),
        ("max_size_pages", Val::Int(-1)),
        ("growth", Val::Int(64)),
        ("is_percent_growth", Val::Bool(false)),
        ("is_read_only", Val::Bool(false)),
        ("filegroup_read_only", Val::Bool(false)),
        ("is_sparse", Val::Bool(false)),
        ("database_is_snapshot", Val::Bool(false)),
        ("used_pages", Val::Int(64)),
    ])
}
