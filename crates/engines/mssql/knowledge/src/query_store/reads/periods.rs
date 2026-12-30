//! "What changed" from Query Store: every query and plan in two periods, snapped to Query Store's intervals.
//!
//! Period boundaries move to the start of the interval they fall in, so an interval belongs wholly to one period.
//! Averages are weighted by executions; the fastest and slowest run come from the intervals' own min and max.

use std::collections::BTreeMap;

use culprit_model::period::{Period, PeriodData, PeriodStats, PlanPeriods, QueryPeriods, epoch};
use culprit_model::workload::TimelineSource;
use culprit_model::{Bounded, message};

use crate::query_store::periods::MAX_QUERIES;
use crate::query_store::reads::definitions::{Kind, MAX_QUERY_BYTES};
use crate::query_store::reads::workload::split_parameters;

use crate::query_store::reads::replicas::Population;

use crate::query_store::reads::period_sql::{coverage_sql, literal, per_plan_sql, totals_sql};
use crate::row::{boolean, optional_nonnegative_number};

/// Period selection and both intervals belong to one settled Query Store reader.
pub async fn compare<R: crate::session::SqlServerSession>(
    mut reader: crate::query_store::reads::reader::Reader<R>,
    baseline: &Period,
    recent: &Period,
    population: Option<&culprit_model::NativeIdentity>,
) -> culprit_model::Result<Option<PeriodData>> {
    let result = match reader.select_population(population) {
        Ok(()) => collect(&mut reader, baseline, recent).await,
        Err(error) => Err(error),
    };
    crate::session::finish(&mut reader, result).await
}

pub async fn collect<R: crate::session::SqlServerSession>(
    reader: &mut crate::query_store::reads::reader::Reader<R>,
    baseline: &Period,
    recent: &Period,
) -> culprit_model::Result<Option<PeriodData>> {
    let (Some(b0), Some(r0), Some(r1)) = (literal(&baseline.start), literal(&recent.start), literal(&recent.end))
    else {
        return Ok(None);
    };
    let totals = |population| totals_sql(&b0, &r0, &r1, population);
    let of_all_groups = reader.rows_that_choose(&totals(Population::AllGroups), (&baseline.start, &recent.end)).await?;
    let population = reader.population().await?;
    if population == Population::AllGroups {
        return Err(reader.source_changed());
    }
    let mut data = PeriodData {
        source: TimelineSource::IntervalHistory,
        population: population.identity()?,
        baseline: baseline.clone(),
        recent: recent.clone(),
        ..Default::default()
    };
    let rows = match of_all_groups {
        Some(mut rows) => {
            rows.retain(|row| Population::from_row(row).is_ok_and(|group| group == population));
            rows
        }
        None => reader.read_rows(&totals(population)).await?,
    };
    for r in rows {
        if Population::from_row(&r)? != population {
            return Err(reader.source_changed());
        }
        let stats = PeriodStats::new(
            optional_nonnegative_number(&r, "executions")?,
            optional_nonnegative_number(&r, "total_ms")?,
        );
        let snapped =
            Period { start: r.str("period_start").unwrap_or_default(), end: r.str("period_end").unwrap_or_default() };
        if boolean(&r, "recent")? {
            data.recent_total = stats;
            data.recent = snapped;
        } else {
            data.baseline_total = stats;
            data.baseline = snapped;
        }
    }
    // Snapped periods can't run past what was asked for.
    data.recent.end = min_iso(&data.recent.end, &recent.end);
    data.baseline.end = min_iso(&data.baseline.end, &data.recent.start);
    if data.baseline.start.is_empty() {
        data.baseline = baseline.clone();
    }
    if data.recent.start.is_empty() {
        data.recent = recent.clone();
    }
    let coverage = reader.read_rows(&coverage_sql(&b0, &r0, &r1, population)?).await?.into_iter().next();
    let covered = coverage.as_ref().and_then(|r| r.f64("covered")).unwrap_or(0.0);
    let wanted = coverage.as_ref().and_then(|r| r.f64("wanted")).unwrap_or(baseline.hours() * 3600.0);
    data.baseline_coverage = if wanted > 0.0 { (covered / wanted).clamp(0.0, 1.0) } else { 0.0 };
    // Query Store doesn't say whether a time without an interval was idle or not recorded. So it counts as a gap, and
    // the comparison says where the data ends.
    data.recent_coverage = coverage
        .as_ref()
        .and_then(|r| Some((r.f64("recent_covered").unwrap_or(0.0), r.f64("recent_wanted").filter(|w| *w > 0.0)?)))
        .map(|(covered, wanted)| (covered / wanted).clamp(0.0, 1.0));
    data.recorded_until = coverage
        .as_ref()
        .and_then(|r| r.str("recorded_until"))
        .filter(|until| epoch(until).zip(epoch(&recent.end)).is_some_and(|(until, end)| until < end));

    let mut queries: BTreeMap<String, QueryPeriods> = BTreeMap::new();
    for r in reader.read_rows(&per_plan_sql(&b0, &r0, &r1, population)).await? {
        if Population::from_row(&r)? != population {
            return Err(reader.source_changed());
        }
        let query_id = r.string("query_id");
        let mut stats = PeriodStats::new(
            optional_nonnegative_number(&r, "executions")?,
            optional_nonnegative_number(&r, "total_ms")?,
        );
        stats.min_ms = r.f64("min_ms");
        stats.max_ms = r.f64("max_ms");
        let is_recent = boolean(&r, "recent")?;
        let q = queries.entry(query_id.clone()).or_insert_with(|| QueryPeriods { query_id, ..Default::default() });
        let side = if is_recent { &mut q.recent } else { &mut q.baseline };
        match side {
            Some(existing) => existing.add(&stats),
            None => *side = Some(stats.clone()),
        }
        let plan_id = r.string("plan_id");
        let plan = match q.plans.iter().position(|p| p.id == plan_id) {
            Some(i) => &mut q.plans[i],
            None => {
                q.plans.push(PlanPeriods { id: plan_id, ..Default::default() });
                q.plans.last_mut().expect("just pushed")
            }
        };
        if is_recent {
            plan.recent = Some(stats);
            plan.first_recent = r.str("first_start");
        } else {
            plan.baseline = Some(stats);
        }
    }

    let mut busiest: Vec<_> = queries.into_values().collect();
    busiest.sort_by(|a, b| time_of(b).total_cmp(&time_of(a)));
    let (busiest, more) = Bounded::of(busiest, MAX_QUERIES).into_parts();
    if more {
        data.notes.push(message!("provider.mssql.query_store.periods.busiest_only", count = busiest.len()).into());
    }
    let mut queries: BTreeMap<_, _> = busiest.into_iter().map(|query| (query.query_id.clone(), query)).collect();
    let ids = queries.keys().cloned().collect::<Vec<_>>();
    for row in reader.definitions(&ids, Kind::Query, MAX_QUERY_BYTES).await? {
        if let Some(query) = queries.get_mut(&row.id) {
            let (_, text) = split_parameters(row.payload.text().unwrap_or_default());
            query.text = text;
            query.object_name = row.object_name;
        }
    }
    data.queries = queries.into_values().collect();
    reader.verify_population().await?;
    Ok(Some(data))
}

/// The time a query took in both periods.
fn time_of(query: &QueryPeriods) -> f64 {
    [&query.baseline, &query.recent].into_iter().flatten().filter_map(|stats| stats.total_ms).sum()
}

fn min_iso(a: &str, b: &str) -> String {
    match (epoch(a), epoch(b)) {
        (Some(x), Some(y)) if y < x => b.to_string(),
        (Some(_), _) => a.to_string(),
        _ => b.to_string(),
    }
}

#[cfg(test)]
mod tests;
