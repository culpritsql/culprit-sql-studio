//! The tempdb version store of one database, as the server answers it.
use crate::row::{NativeRow, Val};

pub fn row() -> NativeRow {
    NativeRow::of(&[("native_rows", Val::Int(1)), ("known_rows", Val::Int(1)), ("reserved_space_kb", Val::Int(0))])
}
