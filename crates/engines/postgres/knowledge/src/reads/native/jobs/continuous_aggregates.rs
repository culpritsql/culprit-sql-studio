//! Read bounded aggregate configuration and qualified materialization metadata.
use super::*;
use crate::timescale::jobs;
use culprit_model::{ErrorCode, SourceFailure};
use culprit_protocol::text_query::ArrayParameter;

pub(super) struct MaterializationRead<'a> {
    pub available: bool,
    pub objectives: &'a crate::reads::freshness::FreshnessObjectives,
    pub server_started_at: &'a str,
}

pub(super) async fn read<R: QueryRead>(
    reader: &mut R,
    catalog: &Discovery,
    limit: u32,
    output: &mut Vec<JobRow>,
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
    let granular_refresh = view.has("granular_refresh_enabled");
    let config_sql = jobs::continuous_aggregate_sql(granular_refresh, limit + 1);
    let max_rows = limit as usize + 1;
    let query = if materialization.available {
        jobs::continuous_aggregate_materialization_sql(granular_refresh, limit + 1)
    } else {
        config_sql.clone()
    };
    let with_objective = || ArrayParameter::Text(materialization.objectives.views());
    let result = match reader.query_array_rows(&query, with_objective(), max_rows).await {
        Err(error) if materialization.available && missing_catalog(&error) => {
            reader.query_array_rows(&config_sql, with_objective(), max_rows).await
        }
        result => result,
    };
    let mut rows = match result {
        Ok(rows) => rows,
        Err(error) if missing_catalog(&error) => {
            return Ok(StateSourceCoverage::unavailable(
                TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE.into(),
                SourceFailure::of(&error, &[TimescaleJobViewKind::ContinuousAggregates.right()]),
                None,
            ));
        }
        Err(error) => return Err(error),
    };
    let part = first_rows(&mut rows, limit);
    let extension = catalog.extension_key()?;
    let points = rows
        .iter()
        .enumerate()
        .map(|(index, row)| {
            let native = jobs::ContinuousAggregateRow::decode(|name| row.value(name))?;
            let materialization_id = native.materialization.as_ref().and_then(|state| state.native_id.clone());
            let mut point = native.into_point(index as u32 + 1)?;
            if point.materialized_only
                && let Some(state) = point.materialization.as_mut()
                && let Some(minutes) = materialization.objectives.for_view(&point.view)
                && let Some(extension) = &extension
            {
                state.objective = Some(TimescaleMaterializationObjective {
                    max_lag_minutes: minutes,
                    extension: extension.clone(),
                    server_started_at: materialization.server_started_at.into(),
                    materialization_id: materialization_id
                        .as_deref()
                        .and_then(|id| id.parse().ok())
                        .ok_or_else(invalid)?,
                });
            }
            JobRow::new(JobValue::Aggregate(Box::new(point)))
        })
        .collect::<Result<Vec<_>>>()?;
    let coverage =
        StateSourceCoverage::observed(TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE.into(), points.len() as u32, true);
    output.extend(points);
    Ok(coverage.with_part(part))
}

fn missing_catalog(error: &culprit_model::Error) -> bool {
    error.detail.is_none() && matches!(error.code, ErrorCode::PermissionDenied | ErrorCode::Unsupported)
}

#[cfg(test)]
pub(super) mod tests;
