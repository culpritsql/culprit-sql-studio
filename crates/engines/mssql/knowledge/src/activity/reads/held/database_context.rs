//! Activity and page lookups reuse the shared native source authority without creating another reader.
use super::{ActivityContext, ActivityReader, IdentityDetail};
pub use crate::local_source::{Context, Detail};
use crate::row::NativeRow;
use crate::session::SqlServerSession;
use culprit_model::Result;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

pub async fn initial<R: SqlServerSession>(reader: &mut ActivityReader<R>) -> Result<Context> {
    read_initial(reader, Detail::Activity).await.map(|(context, _)| context)
}
/// A profiled read must establish database-wide visibility before requesting the population.
pub(super) async fn profiled<R: SqlServerSession>(reader: &mut ActivityReader<R>) -> Result<Context> {
    let (context, row) = read_initial(reader, Detail::Activity).await?;
    if !context.database_wide {
        return Err(ActivityContext::visibility_error(&row, &context.activity)?);
    }
    Ok(context)
}
pub async fn recheck<R: SqlServerSession>(reader: &mut ActivityReader<R>, initial: &Context) -> Result<Context> {
    read_again(reader, initial, Detail::Activity).await.map(|(context, _)| context)
}
/// At most three calls establish the source. Its final proof fits in a single call on either edition.
pub(super) const CHECKED_SOURCE_QUERIES: u32 = 3 + 1;

pub(super) async fn final_proof<R: SqlServerSession>(
    reader: &mut ActivityReader<R>,
    initial: &Context,
    detail: Detail,
) -> Result<Context> {
    initial.check_transport(reader.connection_generation())?;
    let owner = if initial.activity.edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
        read_again(reader, initial, detail).await?.0
    } else {
        crate::local_source::instance_batch::recheck(&mut reader.io, &reader.host, reader.port, detail).await?.0
    };
    initial.check_transport(reader.connection_generation())?;
    Ok(owner)
}

pub async fn read_initial<R: SqlServerSession>(
    reader: &mut ActivityReader<R>,
    detail: Detail,
) -> Result<(Context, NativeRow)> {
    read_initial_as(reader, reader.options.identity, detail).await
}

/// The first proof of the source. From it the reader knows what this release can be asked.
pub async fn read_initial_as<R: SqlServerSession>(
    reader: &mut ActivityReader<R>,
    identity: IdentityDetail,
    detail: Detail,
) -> Result<(Context, NativeRow)> {
    let result = crate::local_source::read_initial(&mut reader.io, &reader.host, reader.port, identity, detail).await?;
    let observed = &result.0.activity;
    reader.request_page_server_read_capability = observed.request_page_server_read_capability;
    Ok(result)
}
pub async fn read_again<R: SqlServerSession>(
    reader: &mut ActivityReader<R>,
    initial: &Context,
    detail: Detail,
) -> Result<(Context, NativeRow)> {
    crate::local_source::read_again(&mut reader.io, &reader.host, reader.port, initial, detail).await
}

#[cfg(test)]
mod tests;
