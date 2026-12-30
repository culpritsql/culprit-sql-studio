use crate::event_files::fixture::FILE;
use crate::row::{NativeRow, Val};

/// One deadlock, as a person's own request gets it.
pub fn file_row(at: &str, xml: &str) -> NativeRow {
    NativeRow::of(&[
        ("file_name", Val::Text(FILE.into())),
        ("file_offset", Val::Int(512)),
        ("at", Val::Text(at.into())),
        ("event_xml", Val::Text(xml.into())),
    ])
}
