use crate::catalog::reads::index_operations::layout;
use crate::row::{NativeRow, Val};

pub fn row() -> NativeRow {
    let mut columns = layout::COUNTERS.iter().map(|(_, column)| (*column, Val::Int(0))).collect::<Vec<_>>();
    columns.extend([
        ("database_id", Val::Int(5)),
        ("object_id", Val::Int(100)),
        ("index_id", Val::Int(1)),
        ("partition_number", Val::Int(1)),
        ("hobt_id", Val::Null),
        ("schema_name", Val::Text("dbo".into())),
        ("object_name", Val::Text("Orders".into())),
        ("index_name", Val::Text("ix_Orders".into())),
        ("object_type", Val::Text("U".into())),
        ("engine_internal", Val::Int(0)),
        ("leading_identity", Val::Int(0)),
        ("leading_default", Val::Text("(NEXT VALUE FOR [dbo].[ids])".into())),
        ("optimize_sequential", Val::Null),
    ]);
    NativeRow::of(&columns)
}

pub fn layout_row(sequential: bool, missing: &[&str]) -> NativeRow {
    let mut columns = layout::COUNTERS
        .iter()
        .map(|(_, column)| *column)
        .chain(["database_id", "object_id", "index_id", "partition_number", "hobt_id"])
        .map(|name| (name, Val::Int(i64::from(!missing.contains(&name)))))
        .collect::<Vec<_>>();
    columns.extend([("metadata_visibility", Val::Int(1)), ("sequential_option", Val::Int(i64::from(sequential)))]);
    NativeRow::of(&columns)
}
