//! Scripted authority helpers for the same declared read as the live driver.
#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
use crate::{activity::IdentityDetail, value::Rec};
#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
use culprit_model::Result;
pub(crate) use culprit_mssql_knowledge::local_source::*;
#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
use culprit_protocol::NativeReadContext;
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub(crate) fn scripted_azure_context(row: &Rec) -> Result<NativeReadContext> {
    let original = decode(row, "fixture.invalid", 1433, IdentityDetail::AzureDatabase, None, None)?;
    original.completed(&original)
}

#[cfg(test)]
pub(crate) fn test_azure_authority(row: &Rec) -> Result<Context> {
    decode(&crate::activity::tests::authority(row), "fixture.invalid", 1433, IdentityDetail::AzureDatabase, None, None)
}

#[cfg(test)]
mod native_tests;
#[cfg(test)]
mod tests;
