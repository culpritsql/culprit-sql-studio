//! What a server answers when a list asks which objects there are.
use super::object_list::{object_of, objects_sql};
use crate::{
    catalog::capture::CatalogRead,
    row::{NativeRow, Val, integer},
};
use std::collections::BTreeSet;

/// Those that these rows belong to. None for a catalog that isn't read by its objects.
pub fn known_objects<'a>(read: CatalogRead, rows: impl IntoIterator<Item = &'a NativeRow>) -> Option<Vec<NativeRow>> {
    objects_sql(read)?;
    let database = |row| integer(row, "database_id").unwrap();
    let objects =
        rows.into_iter().filter_map(|row| Some((object_of(read, row)?, database(row)))).collect::<BTreeSet<_>>();
    let row = |(number, database): (i32, _)| {
        NativeRow::of(&[("database_id", Val::Int(database)), ("object_id", Val::Int(number.into()))])
    };
    Some(objects.into_iter().map(row).collect())
}
