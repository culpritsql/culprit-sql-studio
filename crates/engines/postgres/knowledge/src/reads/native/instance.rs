//! Driver execution for native PostgreSQL lineage and endpoint reads; SQL and decoding live in Knowledge.
use super::*;
pub use crate::instance::Instance;

pub async fn read<R: QueryRead>(reader: &mut R, version: u32) -> Result<Instance> {
    let sql = crate::instance::instance_sql(version)?;
    let row = one(reader, &sql).await?;
    crate::instance::decode_instance(&row)
}

#[cfg(test)]
mod tests;
