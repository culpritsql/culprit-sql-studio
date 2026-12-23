//! The rows that identify one SQL Server process.
use crate::row::{NativeRow, Val, replace};

pub fn metadata() -> NativeRow {
    NativeRow::of(&[
        ("edition", Val::Int(3)),
        ("major", Val::Text("16".into())),
        ("server_name", Val::Text("fixture-machine\\NATIVE".into())),
        ("machine_name", Val::Text("fixture-machine".into())),
        ("process_id", Val::Int(42)),
        ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
    ])
}

/// Azure SQL Database keeps reporting version 12 and names no machine or process.
pub fn azure_metadata() -> NativeRow {
    NativeRow::of(&[
        ("edition", Val::Int(5)),
        ("major", Val::Text("12".into())),
        ("server_name", Val::Text("fixture-machine\\NATIVE".into())),
        ("machine_name", Val::Null),
        ("process_id", Val::Null),
        ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
    ])
}

/// What a server of this edition says about itself.
pub fn metadata_of(edition: i64) -> NativeRow {
    if edition == 5 {
        return azure_metadata();
    }
    replace(&metadata(), &[("edition", Val::Int(edition))])
}

pub fn epoch(ticks: i64) -> NativeRow {
    NativeRow::of(&[("started_at_ticks", Val::Int(ticks)), ("ms_ticks", Val::Int(500))])
}
