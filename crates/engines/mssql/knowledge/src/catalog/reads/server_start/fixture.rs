//! The start of a server, as the server answers it.
use crate::row::{NativeRow, Val};

pub fn row(started_at: &str, seconds: f64) -> NativeRow {
    NativeRow::of(&[("started_at", Val::Text(started_at.into())), ("seconds", Val::Float(seconds))])
}
