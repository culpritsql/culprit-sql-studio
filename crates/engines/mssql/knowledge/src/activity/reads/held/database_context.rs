//! Activity and page lookups reuse the shared native source authority without creating another reader.
use super::{ActivityContext, ActivityReader};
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
pub async fn read_initial<R: SqlServerSession>(
    reader: &mut ActivityReader<R>,
    detail: Detail,
) -> Result<(Context, NativeRow)> {
    let result =
        crate::local_source::read_initial(&mut reader.io, &reader.host, reader.port, reader.options.identity, detail)
            .await?;
    let observed = &result.0.activity;
    reader.request_page_server_read_capability = observed.request_page_server_read_capability;
    reader.statement_names = crate::activity::reads::session_context::has_statement_names(observed.major);
    reader.memory_hint = crate::SqlServerVersion::from_native(observed.edition, observed.major)
        .is_ok_and(crate::SqlServerVersion::supports_memory_hint);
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
