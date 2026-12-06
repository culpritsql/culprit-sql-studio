use super::*;
#[cfg(any(test, feature = "native-test-support"))]
pub use culprit_postgres_knowledge::instance::StatementCatalog;
pub use culprit_postgres_knowledge::instance::{Metadata, MetadataCatalogs};

pub async fn read<R: QueryRead>(reader: &mut R, host: &str, port: u16) -> Result<Metadata> {
    read_context(reader, host, port, MetadataCatalogs::Statements).await
}

/// The same native database/process/permission context, without inspecting an unrelated extension catalog.
pub async fn activity<R: QueryRead>(reader: &mut R, host: &str, port: u16) -> Result<Metadata> {
    read_context(reader, host, port, MetadataCatalogs::Activity).await
}

pub(crate) async fn operational<R: QueryRead>(reader: &mut R, host: &str, port: u16) -> Result<Metadata> {
    read_context(reader, host, port, MetadataCatalogs::Operational).await
}

async fn read_context<R: QueryRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    catalogs: MetadataCatalogs,
) -> Result<Metadata> {
    let sql = culprit_postgres_knowledge::instance::metadata_sql(catalogs);
    let row = one(reader, &sql).await?;
    crate::probe::ensure_postgres(&text(&row, "build")?)?;
    culprit_postgres_knowledge::instance::decode_metadata(&row, host, port)
}

#[cfg(test)]
mod tests;
