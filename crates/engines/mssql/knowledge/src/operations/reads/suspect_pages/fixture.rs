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
        ("table_is_full", Val::Int(0)),
        ("page_verify_option", Val::Int(2)),
        ("page_verify_option_desc", Val::Text("CHECKSUM".into())),
        ("last_good_checkdb_without_offset", Val::Text("2019-12-28T02:00:00".into())),
        ("database_created_without_offset", Val::Text("2018-04-09T09:12:43.120".into())),
        ("before_database", Val::Int(0)),
        ("last_native_at", if active == 0 { Val::Null } else { Val::Text("2019-12-30T15:00:00.123".into()) }),
        ("pages", if active == 0 { Val::Null } else { Val::Text(pages(active)) }),
    ])
}

/// As SQL Server lists them, with each kind of damage in turn.
fn pages(active: i64) -> String {
    let page = |page: i64| {
        let event = (page - 1) % 3 + 1;
        format!(
            r#"{{"file_id":1,"page_id":{page},"event_type":{event},"last_reported":"2019-12-30T15:00:00.123","minutes_ago":2340}}"#
        )
    };
    format!("[{}]", (1..=active.min(10)).map(page).collect::<Vec<_>>().join(","))
}
