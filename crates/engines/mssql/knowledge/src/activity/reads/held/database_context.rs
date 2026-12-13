//! Activity and page lookups reuse the shared native source authority without creating another reader.
use super::ActivityReader;
pub use crate::local_source::{Context, Detail};
use crate::row::NativeRow;
use crate::session::SqlServerSession;
use culprit_model::Result;

pub async fn initial<R: SqlServerSession>(reader: &mut ActivityReader<R>) -> Result<Context> {
    read_initial(reader, Detail::Activity).await.map(|(context, _)| context)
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
    reader.request_page_server_read_capability = result.0.activity.request_page_server_read_capability;
    Ok(result)
}
pub async fn read_again<R: SqlServerSession>(
    reader: &mut ActivityReader<R>,
    initial: &Context,
    detail: Detail,
) -> Result<(Context, NativeRow)> {
    crate::local_source::read_again(&mut reader.io, &reader.host, reader.port, initial, detail).await
}
