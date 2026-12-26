//! What a server answers when a list asks which objects there are.
use super::object_list::{object_of, objects_sql};
use crate::{
    catalog::capture::CatalogRead,
    row::{NativeRow, Val},
};
use std::collections::BTreeSet;

/// Those that these rows belong to. None for a catalog that isn't read by its objects.
pub fn known_objects<'a>(read: CatalogRead, rows: impl IntoIterator<Item = &'a NativeRow>) -> Option<Vec<NativeRow>> {
    objects_sql(read)?;
    let numbers = rows.into_iter().filter_map(|row| object_of(read, row)).collect::<BTreeSet<_>>();
    Some(numbers.into_iter().map(|number| NativeRow::of(&[("object_id", Val::Int(number.into()))])).collect())
}
