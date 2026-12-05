//! Read bounded aggregate configuration and qualified materialization metadata.
use super::*;
use culprit_postgres_knowledge::timescale::jobs;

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
    let granular_refresh = view.has("granular_refresh_enabled");
    let config_sql = jobs::continuous_aggregate_sql(granular_refresh, limit + 1);
    let max_rows = limit as usize + 1;
    let query = if materialization.available {
        jobs::continuous_aggregate_materialization_sql(granular_refresh, limit + 1)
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
            let native = jobs::ContinuousAggregateRow::decode(|name| row.value(name))?;
            let materialization_id = native.materialization.as_ref().and_then(|state| state.native_id.clone());
            let mut point = project(native, index as u32 + 1)?;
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

fn project(row: jobs::ContinuousAggregateRow, position: u32) -> Result<TimescaleContinuousAggregate> {
    let relation = |value: jobs::Relation| TimescaleRelationLabel { schema: value.schema, name: value.name };
    let point = TimescaleContinuousAggregate {
        position,
        materialization: row
            .materialization
            .map(|state| TimescaleMaterialization::from_native_micros(state.watermark, state.modified_range))
            .transpose()?,
        observed_at: row.observed_at,
        view: relation(row.view),
        source_hypertable: relation(row.source_hypertable),
        materialization_hypertable: relation(row.materialization_hypertable),
        owner: row.owner,
        materialized_only: row.materialized_only,
        compression_enabled: row.compression_enabled,
        granular_refresh_enabled: row.granular_refresh_enabled,
    };
    point.is_valid().then_some(point).ok_or_else(invalid)
}

#[cfg(test)]
mod tests;
