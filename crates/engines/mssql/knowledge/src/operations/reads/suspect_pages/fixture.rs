use crate::row::{NativeRow, Val};

pub fn row(active: i64, retained: i64) -> NativeRow {
    NativeRow::of(&[
        ("native_error", Val::Int(0)),
        ("observed_at", Val::Text("2020-01-01T06:00:00.5000000Z".into())),
        ("native_database_id", Val::Int(7)),
        ("database_name", Val::Text("sample".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("count", Val::Int(active)),
        ("retained_rows", Val::Int(retained)),
        ("last_native_at", if active == 0 { Val::Null } else { Val::Text("2019-12-30T15:00:00.123".into()) }),
    ])
}
