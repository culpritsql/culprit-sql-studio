#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::catalog::reads::columns::*;

#[cfg(test)]
use crate::value::Rec;
#[cfg(test)]
use culprit_model::Result;
#[cfg(test)]
use culprit_mssql_knowledge::catalog::columns::NativeColumn;

#[cfg(test)]
pub(crate) fn decode(row: &Rec, limit: usize) -> Result<NativeColumn> {
    NativeColumn::decode(row, limit, crate::conn::standalone_owner().grammar())
}

#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub(crate) mod fixture;
#[cfg(test)]
pub(crate) mod tests;
