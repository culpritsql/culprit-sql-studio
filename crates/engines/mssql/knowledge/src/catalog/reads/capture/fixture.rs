//! What a server answers when a list asks which objects there are.
use super::object_list::object_of;
use crate::{
    catalog::capture::CatalogRead,
    row::{NativeRow, Val, integer},
};
use std::collections::BTreeSet;

/// Those that these rows belong to.
pub fn known_objects<'a>(read: CatalogRead, rows: impl IntoIterator<Item = &'a NativeRow>) -> Vec<NativeRow> {
    let database = |row| integer(row, "database_id").unwrap();
    let objects = rows.into_iter().map(|row| (object_of(read, row), database(row))).collect::<BTreeSet<_>>();
    let row = |(number, database): (i32, _)| {
        NativeRow::of(&[("database_id", Val::Int(database)), ("object_id", Val::Int(number.into()))])
    };
    objects.into_iter().map(row).collect()
}
