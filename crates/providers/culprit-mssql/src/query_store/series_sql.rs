//! Native source operations for database-side Query Store bucket aggregation.
use super::window_sql::IntervalFilter;

pub(super) fn totals_sql(minutes: u32, population: super::replicas::Population, window: &IntervalFilter) -> String {
    culprit_mssql_knowledge::query_store::timeline::totals_sql(
        minutes,
        &super::replicas::population_sql(population),
        &window.declaration,
        &window.membership,
        &crate::statement_origin::application_candidates_sql("t.query_sql_text"),
    )
}

pub(super) fn per_query_sql(
    minutes: u32,
    ids: &str,
    population: super::replicas::Population,
    window: &IntervalFilter,
) -> String {
    culprit_mssql_knowledge::query_store::timeline::per_query_sql(
        minutes,
        ids,
        &super::replicas::population_sql(population),
        &window.declaration,
        &window.membership,
        super::catalog_sql::query_identity_columns!("p.query_id"),
    )
}

pub(crate) use culprit_mssql_knowledge::query_store::sql::INTERVAL_SQL;
