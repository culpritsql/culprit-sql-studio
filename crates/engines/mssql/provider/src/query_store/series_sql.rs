//! Native source operations for database-side Query Store bucket aggregation.
use std::num::NonZeroU32;

use culprit_model::Result;

use super::window_sql::IntervalFilter;
use crate::read::Parameter;

pub(super) fn totals_sql(
    minutes: NonZeroU32,
    population: super::replicas::Population,
    window: &IntervalFilter,
) -> Result<(String, Vec<Parameter>)> {
    culprit_mssql_knowledge::query_store::timeline::totals_sql(
        minutes,
        window.parameters.len() + 1,
        &super::replicas::population_sql(population),
        window.declaration,
        &window.membership,
        &crate::statement_origin::application_candidates_sql("t.query_sql_text"),
    )
}

pub(super) fn per_query_sql(
    minutes: NonZeroU32,
    ids: &[i64],
    population: super::replicas::Population,
    window: &IntervalFilter,
) -> Result<(String, Vec<Parameter>)> {
    culprit_mssql_knowledge::query_store::timeline::per_query_sql(
        minutes,
        ids,
        window.parameters.len() + 1,
        &super::replicas::population_sql(population),
        window.declaration,
        &window.membership,
        super::catalog_sql::query_identity_columns!("p.query_id"),
    )
}

pub(crate) use culprit_mssql_knowledge::query_store::sql::INTERVAL_SQL;
