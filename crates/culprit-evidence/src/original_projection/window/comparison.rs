//! Compare whole, contiguous native intervals using the original measurement populations.
//! The caller owns native grouping and plan binding. A missing population is never zero.
use super::{PreparedPopulation, invalid};
use chrono::{DateTime, FixedOffset};
use culprit_model::{
    Result,
    changes::{self, ChangeRequest, Period, PeriodData, PeriodStats, PlanPeriods, QueryPeriods},
    derived_diagnosis::{CollectedQueryPopulation, runtime::CapturedTotals},
    locate_error,
    native_counters::MAX_EXACT_COUNT,
    time::canonical_time,
    workload::{PlanVariant, QueryStat, TimelineSource, Workload},
};
use culprit_protocol::{CollectedComparisonGap, CollectedWindowInput, PublishedResourceWindow};
use std::collections::{BTreeMap, BTreeSet};

pub const RULES_VERSION: &str = "native-interval-comparison-2";

/// The baseline and recent period begin at the corresponding original input indices.
/// Keep any earlier inputs for the full workload, outside the two comparison periods.
pub struct PeriodSelection {
    pub baseline: usize,
    pub recent: usize,
    pub before: PublishedResourceWindow,
    pub after: PublishedResourceWindow,
    population: CollectedQueryPopulation,
}

impl PeriodSelection {
    /// Inputs belong to a single, time-ordered chain admitted by the original reader.
    pub fn select<'a>(
        inputs: impl ExactSizeIterator<Item = &'a CollectedWindowInput> + Clone,
        observed: &PublishedResourceWindow,
        qualified: bool,
        population: &CollectedQueryPopulation,
        gaps: &mut Vec<CollectedComparisonGap>,
    ) -> Result<Option<Self>> {
        let count = inputs.len();
        if count == 0 {
            return Err(locate_error!(invalid()));
        }
        let prior = gaps.len();
        if !qualified {
            gaps.push(CollectedComparisonGap::UnqualifiedScope);
        }
        if *population == CollectedQueryPopulation::Unknown {
            gaps.push(CollectedComparisonGap::UnknownPopulation);
        }
        if inputs.clone().any(|input| !input.read_complete) {
            gaps.push(CollectedComparisonGap::IncompleteOriginal);
        }
        if count < 2 {
            gaps.push(CollectedComparisonGap::TooFewIntervals);
        }
        if gaps.len() != prior {
            return Ok(None);
        }

        let first = time(&observed.from)?;
        let end = time(&observed.until)?;
        let requested = changes::resolve(
            &ChangeRequest::default(),
            (first.timestamp_millis() as f64 / 1000.0, end.timestamp_millis() as f64 / 1000.0),
        )?;
        let boundaries = native_boundaries(inputs, first, end)?;
        let recent = nearest(&boundaries, 1..count, &requested.1.start)?;
        let baseline = nearest(&boundaries, 0..recent, &requested.0.start)?;
        let before = PublishedResourceWindow {
            from: canonical_time(&boundaries[baseline].to_rfc3339())?,
            until: canonical_time(&boundaries[recent].to_rfc3339())?,
        };
        let after = PublishedResourceWindow { from: before.until.clone(), until: observed.until.clone() };
        retain_boundary(&requested.0, &before, gaps)?;
        retain_boundary(&requested.1, &after, gaps)?;
        Ok(Some(Self { baseline, recent, before, after, population: population.clone() }))
    }

    /// Judge coverage and measurements on the very populations used to construct the report.
    pub fn measurements<P, C, R, W>(
        &self,
        before: &Population<P, C, R, W>,
        after: &Population<P, C, R, W>,
        gaps: &mut Vec<CollectedComparisonGap>,
    ) -> Result<Option<PeriodData>> {
        if before.population != self.population || after.population != self.population {
            return Err(locate_error!(invalid()));
        }
        let (Some(baseline_total), Some(recent_total)) = (totals(before)?, totals(after)?) else {
            gaps.push(CollectedComparisonGap::MissingRuntimeDenominator);
            return Ok(None);
        };
        if before.partial || after.partial {
            gaps.push(CollectedComparisonGap::IncompleteQueryProjection);
        }
        let before_queries = queries(before);
        let after_queries = queries(after);
        let data = PeriodData {
            source: TimelineSource::NativeIntervals,
            population: match &before.population {
                CollectedQueryPopulation::Population { identity } => Some(identity.clone()),
                _ => None,
            },
            baseline: Period { start: self.before.from.clone(), end: self.before.until.clone() },
            recent: Period { start: self.after.from.clone(), end: self.after.until.clone() },
            baseline_total,
            recent_total,
            baseline_coverage: 1.0,
            queries: query_periods(&before_queries, &after_queries, gaps)?,
            ..Default::default()
        };
        Ok(Some(data))
    }
}

fn time(value: &str) -> Result<DateTime<FixedOffset>> {
    DateTime::parse_from_rfc3339(value).map_err(|_| locate_error!(invalid()))
}

/// Comparison requires one whole continuous chain. A missing interval is not zero workload.
fn native_boundaries<'a>(
    inputs: impl ExactSizeIterator<Item = &'a CollectedWindowInput>,
    mut expected: DateTime<FixedOffset>,
    end: DateTime<FixedOffset>,
) -> Result<Vec<DateTime<FixedOffset>>> {
    let mut starts = Vec::with_capacity(inputs.len());
    for input in inputs {
        let start = time(&input.interval.from)?;
        let until = time(&input.interval.until)?;
        if start != expected || until <= start {
            return Err(locate_error!(invalid()));
        }
        starts.push(start);
        expected = until;
    }
    if expected != end {
        return Err(locate_error!(invalid()));
    }
    Ok(starts)
}

// Native clocks can distinguish adjacent nanoseconds. Only an exact tie favors the earlier input.
fn nearest(boundaries: &[DateTime<FixedOffset>], choices: std::ops::Range<usize>, requested: &str) -> Result<usize> {
    let requested = time(requested)?;
    choices
        .min_by_key(|&index| (boundaries[index].signed_duration_since(requested).abs(), index))
        .ok_or_else(|| locate_error!(invalid()))
}
fn retain_boundary(
    requested: &Period,
    selected: &PublishedResourceWindow,
    gaps: &mut Vec<CollectedComparisonGap>,
) -> Result<()> {
    if time(&requested.start)? != time(&selected.from)? || time(&requested.end)? != time(&selected.until)? {
        gaps.push(CollectedComparisonGap::NativeBoundarySelected {
            requested: requested.clone(),
            selected: Period { start: selected.from.clone(), end: selected.until.clone() },
        });
    }
    Ok(())
}

type Population<P, C, R, W> = PreparedPopulation<Workload<P, C, PlanVariant<R>, W>>;
type Query<P, C, R, W> = QueryStat<P, C, PlanVariant<R>, W>;

fn queries<P, C, R, W>(prepared: &Population<P, C, R, W>) -> BTreeMap<&str, &Query<P, C, R, W>> {
    prepared.workload.iter().flat_map(|workload| &workload.queries).map(|query| (query.id.as_str(), query)).collect()
}
fn totals<W>(prepared: &PreparedPopulation<W>) -> Result<Option<PeriodStats>> {
    let Some(total) = prepared.totals.as_ref().and_then(CapturedTotals::denominator) else {
        return Ok(None);
    };
    if total.executions > 0.0 && prepared.workload.is_none() {
        return Ok(None);
    }
    Ok(Some(stats(total.executions, total.time_ms, None, None)?))
}

fn query_periods<P, C, R, W>(
    before: &BTreeMap<&str, &Query<P, C, R, W>>,
    after: &BTreeMap<&str, &Query<P, C, R, W>>,
    gaps: &mut Vec<CollectedComparisonGap>,
) -> Result<Vec<QueryPeriods>> {
    let keys = before.keys().chain(after.keys()).copied().collect::<BTreeSet<_>>();
    let mut output = Vec::new();
    for id in keys {
        let earlier = before.get(id).copied();
        let later = after.get(id).copied();
        let basis = earlier.or(later).ok_or_else(|| locate_error!(invalid()))?;
        if earlier.zip(later).is_some_and(|(a, b)| a.text != b.text || a.object_name != b.object_name) {
            return Err(locate_error!(invalid()));
        }
        let mut query = QueryPeriods {
            query_id: id.into(),
            text: basis.text.clone(),
            object_name: basis.object_name.clone(),
            baseline: earlier.map(query_stats).transpose()?,
            recent: later.map(query_stats).transpose()?,
            ..Default::default()
        };
        if earlier.is_none() || later.is_none() {
            query.untracked = Some(culprit_model::t!("core.changes.reason.native_intervals"));
            gaps.push(CollectedComparisonGap::QueryMissingFromPeriod { query_id: id.into() });
        }
        if let Some((before, after)) = earlier.zip(later) {
            if before.plans.len() == 1
                && after.plans.len() == 1
                && before.plans[0].native_identity.is_some()
                && after.plans[0].native_identity.is_some()
            {
                add_plan(&mut query.plans, &before.plans[0], true)?;
                add_plan(&mut query.plans, &after.plans[0], false)?;
            } else {
                gaps.push(CollectedComparisonGap::PlanMixUnestablished { query_id: id.into() });
            }
        }
        output.push(query);
    }
    Ok(output)
}
fn query_stats<P, C, R, W>(query: &Query<P, C, R, W>) -> Result<PeriodStats> {
    stats(
        query.executions,
        query.total_time_ms,
        query.spread.as_ref().and_then(|spread| spread.min_ms),
        query.max_time_ms,
    )
}
fn stats(executions: f64, total_ms: f64, min_ms: Option<f64>, max_ms: Option<f64>) -> Result<PeriodStats> {
    if !executions.is_finite()
        || executions < 0.0
        || executions.fract() != 0.0
        || executions > MAX_EXACT_COUNT as f64
        || !total_ms.is_finite()
        || total_ms < 0.0
    {
        return Err(locate_error!(invalid()));
    }
    Ok(PeriodStats { min_ms, max_ms, ..PeriodStats::measured(executions, total_ms) })
}
fn add_plan<R>(plans: &mut Vec<PlanPeriods>, plan: &PlanVariant<R>, earlier: bool) -> Result<()> {
    let index = match plans.iter().position(|candidate| candidate.id == plan.id) {
        Some(index) => index,
        None => {
            plans.push(PlanPeriods { id: plan.id.clone(), ..Default::default() });
            plans.len() - 1
        }
    };
    let value = stats(plan.executions, plan.total_time_ms, plan.min_time_ms, plan.max_time_ms)?;
    if earlier {
        plans[index].baseline = Some(value);
    } else {
        plans[index].recent = Some(value);
        plans[index].first_recent = plan.first_seen.clone();
    }
    Ok(())
}

#[cfg(test)]
mod tests;
