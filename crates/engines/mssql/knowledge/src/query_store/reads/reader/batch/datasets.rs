//! One frozen native dataset feeds every selected population in a batch.
use super::*;
use crate::query_store::identity as decode;
use crate::query_store::reads::replicas::Population;
use crate::query_store::reads::{series_sql, waits};
use std::collections::BTreeSet;

#[derive(Clone)]
pub(super) struct PlanWait {
    measurement: waits::Summary,
    identity: NativePlanIdentity,
}

impl<R: SqlServerSession> Reader<R> {
    pub(in crate::query_store::reads::reader) async fn batch_waits(
        &mut self,
        minutes: u32,
        plan_ids: Option<&[String]>,
    ) -> Result<Vec<waits::Summary>> {
        self.load_summaries(minutes).await?;
        let window = self.window(minutes).await?;
        if window.capture == culprit_protocol::wait_semantics::WaitCaptureState::Unavailable {
            return Err(culprit_model::Error::new(
                culprit_model::ErrorCode::Unsupported,
                culprit_model::t!("provider.mssql.query_waits.not_captured"),
            ));
        }
        if self.batch.as_ref().and_then(|batch| batch.waits.as_ref()).is_none() {
            let window = window.interval_filter();
            let sql = waits::all_plans_sql(self.acquisition_population()?, &window);
            let result = self
                .read(&sql, window.parameters, MAX_RESULT_ROWS)
                .await
                .and_then(|rows| self.decode_batch_waits(&rows));
            if let Some(batch) = &mut self.batch {
                batch.waits = Some(result.clone());
            }
            if let Err(error) = &result {
                self.observe_failure(error);
            }
            result?;
        }
        let population = self.population().await?;
        let batch = self.batch.as_ref().ok_or_else(invalid_data)?;
        let measurements = batch.waits.as_ref().ok_or_else(invalid_data)?.as_ref().map_err(Clone::clone)?;
        let plans = self
            .summaries()?
            .iter()
            .filter(|summary| summary.population == population)
            .map(|summary| (summary.plan_id.as_str(), &summary.plan_identity))
            .collect::<HashMap<_, _>>();
        Ok(measurements
            .iter()
            .filter(|wait| wait.measurement.population == population)
            .filter(|wait| {
                plan_ids.is_none_or(|ids| {
                    ids.contains(&wait.identity.plan_id)
                        && plans.get(wait.identity.plan_id.as_str()).is_some_and(|original| **original == wait.identity)
                })
            })
            .map(|wait| {
                let mut measurement = wait.measurement.clone();
                if plan_ids.is_none() {
                    measurement.plan_id = None;
                }
                measurement
            })
            .collect())
    }

    fn decode_batch_waits(&mut self, rows: &[NativeRow]) -> Result<Vec<PlanWait>> {
        let waits = rows
            .iter()
            .map(|row| {
                let measurement = waits::Summary::decode(row, true)?;
                let query = decode::query_identity(row)?;
                let identity = decode::plan_identity_for_query(row, "", query)?
                    .filter(|identity| identity.is_valid() && measurement.plan_id.as_ref() == Some(&identity.plan_id))
                    .ok_or_else(invalid_data)?;
                Ok(PlanWait { measurement, identity })
            })
            .collect::<Result<Vec<_>>>()?;
        if !self.batch_waits_are_consistent(&waits)? {
            return Err(self.source_changed());
        }
        Ok(waits)
    }

    fn batch_waits_are_consistent(&self, waits: &[PlanWait]) -> Result<bool> {
        let summaries = self.summaries()?;
        let queries = summaries
            .iter()
            .map(|summary| (summary.identity.query_id.as_str(), &summary.identity))
            .collect::<HashMap<_, _>>();
        let plans = summaries
            .iter()
            .map(|summary| (summary.plan_id.as_str(), &summary.plan_identity))
            .collect::<HashMap<_, _>>();
        let mut observed = BTreeSet::new();
        for wait in waits {
            let PlanWait { measurement, identity } = wait;
            let changed = plans.get(identity.plan_id.as_str()).is_some_and(|previous| *previous != identity)
                || queries.get(identity.query.query_id.as_str()).is_some_and(|previous| **previous != identity.query);
            if !self.batch_population_is_known(measurement.population)
                || changed
                || !observed.insert((measurement.population, identity.plan_id.clone(), measurement.category_id))
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub async fn series_interval(&mut self) -> Result<u32> {
        self.admit()?;
        if let Some(result) = self.batch.as_ref().and_then(|batch| batch.interval.as_ref()) {
            return result.clone();
        }
        let result = self.read_rows(series_sql::INTERVAL_SQL).await.and_then(|rows| {
            let [row] = rows.as_slice() else { return Err(invalid_data()) };
            u32::try_from(integer(row, "minutes")?).ok().filter(|minutes| *minutes > 0).ok_or_else(invalid_data)
        });
        if let Some(batch) = &mut self.batch {
            batch.interval = Some(result.clone());
        }
        result
    }

    pub async fn series_rows(
        &mut self,
        window_minutes: u32,
        bucket_minutes: u32,
        query_ids: &[String],
    ) -> Result<(Vec<NativeRow>, Vec<NativeRow>)> {
        self.admit()?;
        let bucket = std::num::NonZeroU32::new(bucket_minutes).ok_or_else(invalid_data)?;
        let parsed_ids = crate::query_store::reads::workload::parse_query_ids(query_ids)?;
        if self.batch.is_none() {
            let population = self.population().await?;
            let totals = self
                .window_parameterized_rows(window_minutes, |window| series_sql::totals_sql(bucket, population, window))
                .await?;
            self.validate_series_populations(&totals, population)?;
            let queries = if totals.is_empty() || parsed_ids.is_empty() {
                Vec::new()
            } else {
                self.window_parameterized_rows(window_minutes, |window| {
                    series_sql::per_query_sql(bucket, &parsed_ids, population, window)
                })
                .await?
            };
            self.validate_series_populations(&queries, population)?;
            return Ok((totals, queries));
        }
        self.load_batch_series(window_minutes, bucket_minutes).await?;
        let population = self.population().await?;
        let batch = self.batch.as_ref().ok_or_else(invalid_data)?;
        if query_ids.iter().any(|id| !batch.trend_queries.contains(id)) {
            return Err(invalid_data());
        }
        let selected = |result: &Option<Result<Vec<NativeRow>>>, queries: bool| -> Result<Vec<NativeRow>> {
            Ok(result
                .as_ref()
                .ok_or_else(invalid_data)?
                .as_ref()
                .map_err(Clone::clone)?
                .iter()
                .filter(|row| Population::from_row(row).ok() == Some(population))
                .filter(|row| !queries || query_ids.contains(&row.string("query_id")))
                .cloned()
                .collect())
        };
        Ok((selected(&batch.totals, false)?, selected(&batch.per_query, true)?))
    }

    async fn load_batch_series(&mut self, window_minutes: u32, bucket_minutes: u32) -> Result<()> {
        let bucket = std::num::NonZeroU32::new(bucket_minutes).ok_or_else(invalid_data)?;
        self.load_summaries(window_minutes).await?;
        let batch = self.batch.as_ref().ok_or_else(invalid_data)?;
        if batch.series_minutes.is_some_and(|minutes| minutes != bucket_minutes) {
            return Err(invalid_data());
        }
        if batch.series_minutes.is_none() {
            let askers =
                batch.askers.as_ref().and_then(|result| result.as_ref().ok()).map(Vec::as_slice).unwrap_or_default();
            let queries = crate::query_store::reads::workload::population_trend_queries(
                self.summaries()?,
                batch.top_queries,
                askers,
            )?;
            let batch = self.batch.as_mut().ok_or_else(invalid_data)?;
            batch.series_minutes = Some(bucket_minutes);
            batch.trend_queries = queries;
        }
        let population = self.acquisition_population()?;
        if self.batch.as_ref().and_then(|batch| batch.totals.as_ref()).is_none() {
            let result = self
                .window_parameterized_rows(window_minutes, |window| series_sql::totals_sql(bucket, population, window))
                .await
                .and_then(|rows| {
                    self.validate_series_populations(&rows, population)?;
                    Ok(rows)
                });
            if let Some(batch) = &mut self.batch {
                batch.totals = Some(result.clone());
            }
            result?;
        }
        self.batch
            .as_ref()
            .and_then(|batch| batch.totals.as_ref())
            .ok_or_else(invalid_data)?
            .as_ref()
            .map_err(Clone::clone)?;
        if self.batch.as_ref().and_then(|batch| batch.per_query.as_ref()).is_none() {
            let queries = self.batch.as_ref().ok_or_else(invalid_data)?.trend_queries.clone();
            let totals_empty = self
                .batch
                .as_ref()
                .and_then(|batch| batch.totals.as_ref())
                .ok_or_else(invalid_data)?
                .as_ref()
                .map_err(Clone::clone)?
                .is_empty();
            let result = if totals_empty || queries.is_empty() {
                Ok(Vec::new())
            } else {
                match crate::query_store::reads::workload::parse_query_ids(&queries) {
                    Ok(parsed_ids) => self
                        .window_parameterized_rows(window_minutes, |window| {
                            series_sql::per_query_sql(bucket, &parsed_ids, population, window)
                        })
                        .await
                        .and_then(|rows| self.validate_batch_series_queries(rows, &queries)),
                    Err(error) => Err(error),
                }
            };
            if let Some(batch) = &mut self.batch {
                batch.per_query = Some(result.clone());
            }
            result?;
        }
        Ok(())
    }

    fn validate_batch_series_queries(&mut self, rows: Vec<NativeRow>, ids: &[String]) -> Result<Vec<NativeRow>> {
        self.validate_series_populations(&rows, self.acquisition_population()?)?;
        let queries = self
            .summaries()?
            .iter()
            .map(|summary| ((summary.population, summary.identity.query_id.clone()), summary.identity.clone()))
            .collect::<HashMap<_, _>>();
        for row in &rows {
            let identity = decode::query_identity(row)?;
            let population = Population::from_row(row)?;
            if !ids.contains(&identity.query_id)
                || queries.get(&(population, identity.query_id.clone())) != Some(&identity)
            {
                return Err(self.source_changed());
            }
        }
        Ok(rows)
    }

    fn validate_series_populations(&mut self, rows: &[NativeRow], expected: Population) -> Result<()> {
        for row in rows {
            let population = Population::from_row(row)?;
            if !self.batch_population_is_known(population)
                || expected != Population::AllGroups && population != expected
            {
                return Err(self.source_changed());
            }
        }
        Ok(())
    }

    fn acquisition_population(&self) -> Result<Population> {
        Ok(if self.profile.observed().ok_or_else(invalid_data)?.partitioned {
            Population::AllGroups
        } else {
            Population::Unpartitioned
        })
    }

    fn batch_population_is_known(&self, population: Population) -> bool {
        match population {
            Population::ReplicaGroup(_) => self.membership.catalog().is_some_and(|catalog| {
                population.identity().ok().flatten().is_some_and(|identity| catalog.contains(&identity))
            }),
            Population::Unpartitioned => self.profile.observed().is_some_and(|layout| !layout.partitioned),
            Population::AllGroups => false,
        }
    }
}
