pub(crate) use culprit_mssql_knowledge::catalog::reads::indexes::*;

#[cfg(test)]
use crate::value::Rec;
#[cfg(test)]
use culprit_model::Result;

#[cfg(test)]
pub(crate) fn decode(row: &Rec, layout: &Layout) -> Result<NativeIndex> {
    Ok(decode_in(row, layout, crate::conn::standalone_owner().grammar())?)
}

#[cfg(test)]
mod configuration {
    mod tests;
}
#[cfg(test)]
mod columnstore {
    mod tests;
}

#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub(crate) mod fixture;
#[cfg(test)]
pub(crate) mod tests;

#[cfg(any(test, feature = "native-test-support"))]
mod native_tests;
#[cfg(feature = "native-test-support")]
pub use native_tests::{RowgroupFixture, with_rowgroup_fixture};
