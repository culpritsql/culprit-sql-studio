use crate::row::{NativeRow, Val};

pub fn file_row(at: &str, xml: &str) -> NativeRow {
    NativeRow::of(&[
        ("file_name", Val::Text("/var/opt/mssql/log/system_health_0_134388425128000000.xel".into())),
        ("file_offset", Val::Int(512)),
        ("at", Val::Text(at.into())),
        ("event_xml", Val::Text(xml.into())),
    ])
}
