use super::{OptionalColumn, OptionalColumns};
use crate::reads::Answers;
use crate::row::{NativeRow, Val, replace};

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

/// The answers of a server of each release that gets statements of its own. The read first asks which columns the server
/// has, and `answers` has what follows.
pub fn on_each_release(columns: &[OptionalColumn], answers: impl Fn(&OptionalColumns) -> Answers) -> Vec<Answers> {
    let of_release = |release: &OptionalColumns| {
        let all = rows(columns, release.major.unwrap(), release.edition.unwrap()).into_iter().zip(columns);
        let known = all.map(|(row, column)| match &release.fact(*column).unwrap().native_type {
            Some(_) => row,
            None => replace(&row, &[("native_type", Val::Null)]),
        });
        let mut answers = answers(release);
        answers.insert(0, (&["v.may_read_column"], known.collect()));
        answers
    };
    OptionalColumns::of_releases(columns).iter().map(of_release).collect()
}

/// The row as a server with these columns sends it: each of the fields has the code of its column.
pub fn with_codes(row: &NativeRow, release: &OptionalColumns, fields: &[(&str, OptionalColumn)]) -> NativeRow {
    let codes: Vec<_> = fields.iter().map(|(field, column)| (*field, Val::Int(release.code(*column).into()))).collect();
    replace(row, &codes)
}
