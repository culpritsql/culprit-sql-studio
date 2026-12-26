//! An empty queue as the server answers it.
use crate::row::{NativeRow, Val};

pub fn row() -> NativeRow {
    NativeRow::of(&[
        ("confirmed_count", Val::Int(0)),
        ("unattributed_count", Val::Int(0)),
        ("longest_wait_ms", Val::Null),
        ("unattributed_longest_wait_ms", Val::Null),
    ])
}
