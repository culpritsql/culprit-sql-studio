//! What a server answers when a list asks which objects there are.
use crate::row::{NativeRow, Val, code, integer};
use std::collections::BTreeSet;

/// Those that these rows belong to. A constraint and a trigger have a number of their own beside that of their table.
pub fn known_objects<'a>(rows: impl IntoIterator<Item = &'a NativeRow>) -> Vec<NativeRow> {
    let object = |row| code(row, "parent_id").or_else(|_| code(row, "object_id")).unwrap();
    let database = |row| integer(row, "database_id").unwrap();
    let objects = rows.into_iter().map(|row| (object(row), database(row))).collect::<BTreeSet<_>>();
    let row = |(number, database): (i32, _)| {
        NativeRow::of(&[("database_id", Val::Int(database)), ("object_id", Val::Int(number.into()))])
    };
    objects.into_iter().map(row).collect()
}
