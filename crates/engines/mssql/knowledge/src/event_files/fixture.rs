//! What SQL Server answers about the files of an event session.
use super::{Log, WRITTEN_AFTER};
use crate::row::{NativeRow, Val, replace};

/// The only file of a server. It began a day before the recordings.
pub const FILE: &str = "/var/opt/mssql/log/system_health_0_132222456000000000.xel";

impl Log {
    /// The files of a session that nobody has changed.
    pub(crate) fn usual(pattern: &str) -> Self {
        Self { pattern: pattern.into(), written_after: WRITTEN_AFTER }
    }
}

pub fn file_row(path: &str) -> NativeRow {
    NativeRow::of(&[("path", Val::Text(path.into())), ("bytes", Val::Int(1024 * 1024)), ("written_later", Val::Int(0))])
}

/// An event as a step gets it: how many are in front of it, its block of the file and when it happened.
pub fn event_row(number: i64, offset: i64, at: &str, xml: &str) -> NativeRow {
    NativeRow::of(&[
        ("number", Val::Int(number)),
        ("file_name", Val::Text(FILE.into())),
        ("file_offset", Val::Int(offset)),
        ("timestamp_utc", Val::Text(at.into())),
        ("is_cut", Val::Int(0)),
        ("event_xml", Val::Text(xml.into())),
    ])
}

/// A server that doesn't say which files it has. So the read asks for all of them, by the pattern of their names.
pub fn unlisted_files() -> NativeRow {
    unlisted("/var/opt/mssql/log/system_health_*.xel")
}

pub fn unlisted(pattern: &str) -> NativeRow {
    replace(&file_row(pattern), &[("bytes", Val::Null), ("written_later", Val::Null)])
}

/// One step into a flood, one event in each millisecond. It gets as many events as it asks for, so there can be more. Then
/// the read learns how the server compares a time, and asks for shorter ones.
pub fn flood(asked: usize, event: impl Fn(&str) -> String) -> Vec<NativeRow> {
    let at = |nth: usize| format!("2020-01-01T05:59:30.{nth:03}4567Z");
    (0..asked).map(|nth| event_row(nth as i64 + 1, 4_096, &at(nth), &event(&at(nth)))).collect()
}
