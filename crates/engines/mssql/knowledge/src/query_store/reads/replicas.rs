//! Acquire the bounded native Query Store replica catalog, preserving an absent catalog on an empty read.
pub use crate::query_store::population::Population;
pub use crate::query_store::replicas::{
    Catalog, MAX_REPLICA_GROUP_ROWS, PRIMARY, native_catalog, observed_catalog, only_group, requested_group,
    unpartitioned_catalog,
};
use crate::row::NativeRow;
use crate::session::{ReadError, SqlServerSession};
use culprit_model::Result;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

pub fn population_sql(population: Population) -> crate::query_store::sql::PopulationSql {
    crate::query_store::sql::PopulationSql {
        predicate: population.predicate("rs"),
        projection: population.projection("rs"),
        group_by: population.group_by("rs"),
    }
}

pub fn decode_catalog(rows: &[NativeRow]) -> Result<Catalog> {
    Catalog::decode(rows.iter())
}
pub async fn read<R: SqlServerSession>(reader: &mut R) -> Result<Option<Catalog>> {
    let rows = reader
        .query(super::catalog_sql::REPLICAS, vec![], MAX_REPLICA_GROUP_ROWS + 1)
        .await
        .map_err(ReadError::into_error)?;
    if rows.is_empty() { Ok(None) } else { decode_catalog(&rows).map(Some) }
}

#[cfg(test)]
mod tests;
