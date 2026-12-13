#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::activity::reads::held::database_context::*;

#[cfg(test)]
use super::ActivityReader;
#[cfg(test)]
use crate::local_source::Context;
#[cfg(test)]
use crate::value::Rec;
#[cfg(test)]
use culprit_model::Result;

#[cfg(test)]
pub(crate) fn test_azure_authority(row: &Rec) -> Result<Context> {
    crate::local_source::test_azure_authority(row)
}

#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod fixture;

#[cfg(test)]
pub(crate) mod tests;
