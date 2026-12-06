//! Acquire the bounded native Query Store replica catalog, preserving an absent catalog on an empty read.
use crate::{
    read::{NativeRead, ReadError},
    value::Rec,
};
use culprit_model::Result;
pub(crate) use culprit_mssql_knowledge::query_store::{
    population::Population,
    replicas::{
        Catalog, MAX_REPLICA_GROUP_ROWS, native_catalog, observed_catalog, requested_group, unpartitioned_catalog,
    },
};

pub(super) fn population_sql(population: Population) -> culprit_mssql_knowledge::query_store::sql::PopulationSql {
    culprit_mssql_knowledge::query_store::sql::PopulationSql {
        predicate: population.predicate("rs"),
        projection: population.projection("rs"),
        group_by: population.group_by("rs"),
    }
}

pub(crate) fn decode_catalog(rows: &[Rec]) -> Result<Catalog> {
    Catalog::decode(rows.iter().map(std::ops::Deref::deref))
}
pub(crate) async fn read<R: NativeRead>(reader: &mut R) -> Result<Option<Catalog>> {
    let rows = reader
        .query(super::catalog_sql::REPLICAS, vec![], MAX_REPLICA_GROUP_ROWS + 1)
        .await
        .map_err(ReadError::into_error)?;
    if rows.is_empty() { Ok(None) } else { decode_catalog(&rows).map(Some) }
}

#[cfg(test)]
pub(crate) mod tests;
