//! Driver execution for native PostgreSQL lineage and endpoint reads; SQL and decoding live in Knowledge.
use super::*;
pub use culprit_postgres_knowledge::instance::{Instance, endpoint, endpoint_json_sql};

pub(crate) async fn read<R: QueryRead>(reader: &mut R, version: u32) -> Result<Instance> {
    let sql = culprit_postgres_knowledge::instance::instance_sql(version)?;
    let row = one(reader, &sql).await?;
    culprit_postgres_knowledge::instance::decode_instance(&row)
}

#[cfg(test)]
mod tests;
