use crate::value::{Rec, Val};
pub(crate) use culprit_mssql_knowledge::session::scripted::FakeRead;
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::session::scripted::{refusal, traced};

pub(crate) fn replace(row: &Rec, values: &[(&str, Val)]) -> Rec {
    culprit_mssql_knowledge::row::replace(row, values)
}

/// Whether the database can be written to, in every answer: `READ_WRITE`, `READ_ONLY`, or nothing.
#[cfg(test)]
pub(crate) fn with_native_role<E>(
    mut answers: Vec<Result<Vec<Rec>, E>>,
    role: Option<&str>,
) -> Vec<Result<Vec<Rec>, E>> {
    for row in answers.iter_mut().flatten().flatten() {
        let role = || role.map(|role| Val::Text(role.into())).unwrap_or(Val::Null);
        // The batches of the settings carry it in a column of their own.
        *row = replace(row, &[("updateability", role()), ("culprit_settings_updateability", role())]);
    }
    answers
}
