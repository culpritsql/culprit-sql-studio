use super::*;
#[cfg(any(test, feature = "native-test-support"))]
pub use crate::instance::StatementCatalog;
pub use crate::instance::{Metadata, MetadataCatalogs};

pub async fn read<R: QueryRead>(reader: &mut R, host: &str, port: u16) -> Result<Metadata> {
    read_context(reader, host, port, MetadataCatalogs::Statements).await
}

/// The same native database/process/permission context, without inspecting an unrelated extension catalog.
pub async fn activity<R: QueryRead>(reader: &mut R, host: &str, port: u16) -> Result<Metadata> {
    read_context(reader, host, port, MetadataCatalogs::Activity).await
}

pub async fn operational<R: QueryRead>(reader: &mut R, host: &str, port: u16) -> Result<Metadata> {
    read_context(reader, host, port, MetadataCatalogs::Operational).await
}

async fn read_context<R: QueryRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    catalogs: MetadataCatalogs,
) -> Result<Metadata> {
    let sql = crate::instance::metadata_sql(catalogs);
    let row = one(reader, &sql).await?;
    crate::instance::decode_metadata(&row, host, port)
}

#[cfg(test)]
mod tests;
