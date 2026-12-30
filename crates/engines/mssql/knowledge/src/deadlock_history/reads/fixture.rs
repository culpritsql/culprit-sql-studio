use crate::row::{NativeRow, Val, replace};

/// The file that the events of these rows are in.
pub const FILE: &str = "/var/opt/mssql/log/system_health_0_134388425128000000.xel";

pub fn file_row(at: &str, xml: &str) -> NativeRow {
    replace(
        &file_end(Some(512), None),
        &[
            ("event_path", Val::Text(FILE.into())),
            ("event_number", Val::Int(1)),
            ("file_name", Val::Text(FILE.into())),
            ("file_offset", Val::Int(512)),
            ("at", Val::Text(at.into())),
            ("event_bytes", Val::Int(xml.encode_utf16().count() as i64 * 2)),
            ("event_xml", Val::Text(xml.into())),
        ],
    )
}

/// The answer without a deadlock: how far the file was read, and until when events are missing.
pub fn file_end(offset: Option<i64>, missing: Option<&str>) -> NativeRow {
    NativeRow::of(&[
        ("end_path", Val::Text(FILE.into())),
        ("end_offset", offset.map_or(Val::Null, Val::Int)),
        ("missing_until", missing.map_or(Val::Null, |at| Val::Text(at.into()))),
        ("waiting_from", Val::Null),
        ("event_path", Val::Null),
        ("event_start", Val::Null),
        ("event_number", Val::Null),
        ("file_name", Val::Null),
        ("file_offset", Val::Null),
        ("at", Val::Null),
        ("event_bytes", Val::Null),
        ("event_xml", Val::Null),
    ])
}
