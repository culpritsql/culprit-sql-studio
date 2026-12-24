//! Native foreign keys retain ordered column identities and flags before projection into app relationships.
use crate::catalog::foreign_keys::MssqlForeignKey;
use crate::session::SqlServerSession;
use culprit_model::{Result, catalog::ForeignKey};

const MAX_APPLICATION_KEYS: usize = 10_000;

pub use crate::catalog::sql::foreign_keys as select_sql;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

pub async fn application<R: SqlServerSession>(reader: &mut R) -> Result<Vec<ForeignKey>> {
    let rows = super::bounded_rows(reader, &select_sql(), MAX_APPLICATION_KEYS).await?;
    rows.iter().map(|row| MssqlForeignKey::decode(row).map(MssqlForeignKey::into_foreign_key)).collect()
}

#[cfg(test)]
mod tests;
