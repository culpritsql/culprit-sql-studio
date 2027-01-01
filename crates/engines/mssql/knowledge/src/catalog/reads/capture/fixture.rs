//! What a server answers to a list of the catalog.
use crate::reads::Answers;
use crate::row::{NativeRow, Val, code, integer, replace};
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

/// The server has 51 objects, which is one more than the first part takes. At the end there is another one. The rows are the
/// answer to the first part, and the other objects have none.
pub fn recording(row: NativeRow) -> Answers {
    const WHICH_OBJECTS: &[&str] = &["DB_ID() AS database_id,o.object_id FROM sys.objects o"];
    const PART: &[&str] = &[" BETWEEN CONVERT(int,@P2)"];
    let known = known_objects([&row]).remove(0);
    let first = integer(&known, "object_id").unwrap();
    let objects = |many| (first..first + many).map(|id| replace(&known, &[("object_id", Val::Int(id))])).collect();
    vec![(WHICH_OBJECTS, objects(51)), (WHICH_OBJECTS, objects(52)), (PART, vec![row]), (PART, vec![]), (&[], vec![])]
}

/// The row with this text, and how many bytes the server counts for it.
pub fn with_text(row: NativeRow, text: &str, bytes: &str, value: &str) -> NativeRow {
    replace(&row, &[(text, Val::Text(value.into())), (bytes, Val::Int(value.encode_utf16().count() as i64 * 2))])
}
