pub(crate) use culprit_mssql_knowledge::statement_origin::*;

#[cfg(test)]
use crate::value::Rec;

#[cfg(test)]
fn read_prefix(row: &Rec, text: Option<&str>, complete: bool) -> Provenance {
    read_prefix_in(row, text, complete, crate::conn::standalone_owner().grammar())
}

#[cfg(test)]
mod native_tests;
