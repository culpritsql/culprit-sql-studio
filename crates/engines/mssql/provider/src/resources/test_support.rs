use crate::value::{Rec, Val};
pub(crate) use culprit_mssql_knowledge::session::scripted::FakeRead;
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::session::scripted::{Call, refusal, traced};

pub(crate) fn replace(row: &Rec, values: &[(&str, Val)]) -> Rec {
    culprit_mssql_knowledge::row::replace(row, values)
}
