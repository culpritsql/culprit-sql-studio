use crate::activity::reads::held::IdentityDetail;
use crate::local_source::{Context, decode};
use crate::row::NativeRow;
use culprit_model::Result;

pub fn test_azure_authority(row: &NativeRow) -> Result<Context> {
    decode(
        &crate::activity::reads::held::fixture::authority(row),
        "fixture.invalid",
        1433,
        IdentityDetail::AzureDatabase,
        None,
        None,
    )
}

pub fn azure_platform() -> NativeRow {
    crate::instance::fixture::azure_metadata()
}
