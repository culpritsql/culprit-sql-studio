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

/// What a SQL Server answers when a read asks which database it has.
#[cfg(test)]
pub fn local_replies(at: &str) -> Vec<crate::session::ReadResult<Vec<NativeRow>>> {
    // The history of the backups asks for the product once more before that.
    crate::backup_history::fixture::authority_replies(3, at).split_off(1)
}

/// A SQL Server that proved itself and its database at this moment.
#[cfg(test)]
pub async fn local_owner(at: &str) -> Context {
    let mut io = crate::session::scripted::FakeRead::new(local_replies(at));
    Context::read(&mut io, "fixture.invalid", 1433).await.unwrap()
}
