#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::catalog::reads::partitions::*;

#[cfg(test)]
use crate::value::Rec;
#[cfg(test)]
use culprit_model::Result;
#[cfg(test)]
use culprit_mssql_knowledge::catalog::partitions::Boundary;

#[cfg(test)]
pub(crate) fn decode(row: &Rec, maximum_bytes: usize) -> Result<Boundary> {
    Boundary::decode(row, maximum_bytes, crate::conn::standalone_owner().grammar())
}

#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub(crate) mod fixture;
#[cfg(test)]
pub(crate) mod tests;
