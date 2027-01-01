use super::OptionalColumn;
use crate::reads::Answers;
use crate::row::{NativeRow, Val};

/// A server of this version and edition that has all of them and lets the login read them.
pub fn rows(columns: &[OptionalColumn], major: i64, edition: i64) -> Vec<NativeRow> {
    columns
        .iter()
        .map(|column| {
            NativeRow::of(&[
                ("metadata_visibility", Val::Int(1)),
                ("product_major", Val::Int(major)),
                ("engine_edition", Val::Int(edition)),
                ("view_name", Val::Text(column.view.into())),
                ("column_name", Val::Text(column.name.into())),
                ("may_read_view", Val::Int(1)),
                ("may_read_column", Val::Int(1)),
                ("native_type", Val::Text(column.native_type().into())),
            ])
        })
        .collect()
}

/// The answers of a server to a read that first asks about its columns.
pub fn answered_first(columns: Vec<NativeRow>, mut answers: Answers) -> Answers {
    answers.insert(0, (&["v.may_read_column"], columns));
    answers
}
