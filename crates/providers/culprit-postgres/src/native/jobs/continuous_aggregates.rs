//! Read bounded aggregate configuration and qualified materialization metadata.
use super::*;

pub(super) struct MaterializationRead<'a> {
    pub available: bool,
    pub objectives: &'a crate::jobs::FreshnessObjectives,
    pub server_started_at: &'a str,
}

pub(super) async fn read<R: QueryRead>(
    reader: &mut R,
    catalog: &Discovery,
    limit: u32,
    output: &mut Vec<culprit_core::Observation>,
    materialization: MaterializationRead<'_>,
) -> Result<StateSourceCoverage> {
    let Some(view) = catalog.available(TimescaleJobViewKind::ContinuousAggregates) else {
        return Ok(
            catalog.unavailable(TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TimescaleJobViewKind::ContinuousAggregates)
        );
    };
    if limit == 0 {
        return Ok(exhausted(TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE));
    }
    let config_sql = sql(view, limit + 1);
    let max_rows = limit as usize + 1;
    let query = if materialization.available {
        let join = include_str!("continuous_aggregates/materialization.sql");
        format!(
            "SELECT cfg.*,frontier.mat_hypertable_id::text,frontier.watermark::text,frontier.lowest_modified_value::text,frontier.greatest_modified_value::text \
             FROM ({config_sql}) cfg {join} ORDER BY cfg.view_schema,cfg.view_name"
        )
    } else {
        config_sql.clone()
    };
    let result = match reader.query(&query, max_rows).await {
        Err(error) if materialization.available && missing_catalog(&error) => reader.query(&config_sql, max_rows).await,
        result => result,
    };
    let mut rows = match result {
        Ok(rows) => rows,
        Err(error) if missing_catalog(&error) => {
            return Ok(StateSourceCoverage::unavailable(
                TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE.into(),
                error.code,
                None,
            ));
        }
        Err(error) => return Err(error),
    };
    let truncated = rows.len() > limit as usize;
    rows.truncate(limit as usize);
    let extension = catalog.extension_key()?;
    let points = rows
        .iter()
        .enumerate()
        .map(|(index, row)| {
            let mut point = decode(row, index as u32 + 1)?;
            if point.materialized_only
                && let Some(state) = point.materialization.as_mut()
                && let Some(minutes) = materialization.objectives.for_view(&point.view)
                && let Some(extension) = &extension
            {
                state.objective = Some(TimescaleMaterializationObjective {
                    max_lag_minutes: minutes,
                    extension: extension.clone(),
                    server_started_at: materialization.server_started_at.into(),
                    materialization_id: text(row, "mat_hypertable_id")?.parse().map_err(|_| invalid())?,
                });
            }
            Ok(culprit_core::Observation::sample(
                TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE,
                point.key()?,
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                    culprit_core::facts::PostgresFact::TimescaleContinuousAggregate(Box::new(point)),
                )),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut coverage =
        StateSourceCoverage::observed(TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE.into(), points.len() as u32, !truncated);
    if truncated {
        coverage.stopped = Some(CollectionStop::RowLimit);
    }
    output.extend(points);
    Ok(coverage)
}

fn missing_catalog(error: &culprit_core::Error) -> bool {
    error.detail.is_none() && matches!(error.code, ErrorCode::PermissionDenied | ErrorCode::Unsupported)
}

fn materialization(row: &Row) -> Result<Option<TimescaleMaterialization>> {
    let Some(watermark) = row.text("watermark") else { return Ok(None) };
    let watermark: i64 = watermark.parse().map_err(|_| invalid())?;
    let range = match (row.text("lowest_modified_value"), row.text("greatest_modified_value")) {
        (Some(from), Some(through)) => {
            Some((from.parse().map_err(|_| invalid())?, through.parse().map_err(|_| invalid())?))
        }
        (None, None) => None,
        _ => return Err(invalid()),
    };
    TimescaleMaterialization::from_native_micros(watermark, range).map(Some)
}

fn sql(view: &discovery::View, limit: u32) -> String {
    let granular = if view.has("granular_refresh_enabled") { "c.granular_refresh_enabled::text" } else { "NULL::text" };
    format!(
        "WITH stamp AS (SELECT pg_catalog.clock_timestamp() AS at) SELECT {} AS observed_at,\
         c.hypertable_schema::text,c.hypertable_name::text,c.view_schema::text,c.view_name::text,\
         c.view_owner::text,c.materialized_only::text,c.compression_enabled::text,\
         c.materialization_hypertable_schema::text,c.materialization_hypertable_name::text,\
         {granular} AS granular_refresh_enabled FROM timescaledb_information.continuous_aggregates c CROSS JOIN stamp \
         ORDER BY c.view_schema,c.view_name LIMIT {limit}",
        iso("stamp.at"),
    )
}

fn relation(row: &Row, schema: &str, name: &str) -> Result<TimescaleRelationLabel> {
    Ok(TimescaleRelationLabel { schema: text(row, schema)?, name: text(row, name)? })
}
fn decode(row: &Row, position: u32) -> Result<TimescaleContinuousAggregate> {
    let point = TimescaleContinuousAggregate {
        position,
        materialization: materialization(row)?,
        observed_at: text(row, "observed_at")?,
        view: relation(row, "view_schema", "view_name")?,
        source_hypertable: relation(row, "hypertable_schema", "hypertable_name")?,
        materialization_hypertable: relation(
            row,
            "materialization_hypertable_schema",
            "materialization_hypertable_name",
        )?,
        owner: text(row, "view_owner")?,
        materialized_only: flag(row, "materialized_only")?,
        compression_enabled: flag(row, "compression_enabled")?,
        granular_refresh_enabled: match row.value("granular_refresh_enabled") {
            Some(None) => None,
            Some(Some(_)) => Some(flag(row, "granular_refresh_enabled")?),
            None => return Err(invalid()),
        },
    };
    point.is_valid().then_some(point).ok_or_else(invalid)
}

#[cfg(test)]
mod tests;
