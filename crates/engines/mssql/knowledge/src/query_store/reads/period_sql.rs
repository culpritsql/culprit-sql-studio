//! Native period selection and aggregates; query text uses the common bounded definition reader.
use crate::sql_time::utc_offset_iso;
/// A timestamp as a `datetimeoffset` literal. Only ever built from a parsed timestamp, so nothing from outside
/// reaches the SQL text.
pub fn literal(iso: &str) -> Option<String> {
    let t = culprit_model::parse_utc_instant(iso).ok()?;
    Some(format!("'{}'", t.format("%Y-%m-%dT%H:%M:%S+00:00")))
}

pub fn per_plan_sql(b0: &str, r0: &str, r1: &str, population: super::replicas::Population) -> String {
    crate::query_store::periods::per_plan_sql(
        b0,
        r0,
        r1,
        &super::replicas::population_sql(population),
        &crate::statement_origin::application_candidates_sql("t.query_sql_text"),
        &utc_offset_iso("a.first_start"),
    )
}

pub fn totals_sql(b0: &str, r0: &str, r1: &str, population: super::replicas::Population) -> String {
    crate::query_store::periods::totals_sql(
        b0,
        r0,
        r1,
        &super::replicas::population_sql(population),
        &crate::statement_origin::application_candidates_sql("t.query_sql_text"),
        &utc_offset_iso("MIN(start_time)"),
        &utc_offset_iso("MAX(end_time)"),
    )
}

pub fn coverage_sql(
    b0: &str,
    r0: &str,
    r1: &str,
    population: super::replicas::Population,
) -> culprit_model::Result<String> {
    let predicate = match population {
        super::replicas::Population::Unpartitioned => None,
        super::replicas::Population::ReplicaGroup(_) => Some(population.predicate("rs")),
        super::replicas::Population::AllGroups => return Err(crate::row::invalid_data()),
    };
    Ok(crate::query_store::periods::coverage_sql(b0, r0, r1, predicate.as_deref(), &utc_offset_iso("MAX(end_time)")))
}
