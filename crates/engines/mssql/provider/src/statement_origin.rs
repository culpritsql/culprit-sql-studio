pub(crate) use culprit_mssql_knowledge::statement_origin::*;

#[cfg(test)]
use crate::value::Rec;
#[cfg(test)]
use culprit_model::workload::StatementOrigin;

#[cfg(test)]
pub(crate) fn read(row: &Rec, text: Option<&str>) -> Provenance {
    read_in(row, text, crate::conn::standalone_owner().grammar())
}

#[cfg(test)]
fn read_prefix(row: &Rec, text: Option<&str>, complete: bool) -> Provenance {
    read_prefix_in(row, text, complete, crate::conn::standalone_owner().grammar())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod native_tests;
