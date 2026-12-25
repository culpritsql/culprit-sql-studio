//! How the plans of each query ran. The plan that a slower one replaced has mostly run in an earlier hour, so the hours of
//! a day are looked at together.
use super::{HeavyHour, heavy_hour::whole_key};
use culprit_model::{
    Digest, NativePlanIdentity, UtcInstant,
    ledger::{EarlierPages, HourPage, PlanInHour, PlansOfQueries, UtcHour},
    workload::{PlanVariant, QueryStat, share::WorkMeasure},
};
use std::collections::{BTreeMap, btree_map::Entry};

/// Of the time of an hour. No limit is about less, and at most a thousand queries can have as much.
const LEAST_SHARE: f64 = 0.001;

/// Puts the plans of the queries that took enough of the hour on its page. If one plan of a query can't be described, none
/// is kept: it could be the one that ran beside the others.
pub fn keep_plans<P, C, R, W>(page: &mut HourPage, queries: &[QueryStat<P, C, PlanVariant<R>, W>]) {
    let Some(whole) = page.entries.get(&whole_key(WorkMeasure::Elapsed)).map(|whole| whole.size()) else { return };
    for query in queries {
        let plans = query.workload_plans();
        let elapsed: f64 = plans.iter().map(|plan| plan.total_time_ms).sum();
        if plans.is_empty() || elapsed <= 0.0 || elapsed < whole * LEAST_SHARE {
            continue;
        }
        let described: Option<BTreeMap<_, _>> =
            plans.iter().map(|plan| Some((Digest::parse(&plan.id).ok()?, in_hour(plan)?))).collect();
        if let (Ok(id), Some(plans)) = (Digest::parse(&query.id), described) {
            page.plans.insert(id, plans);
        }
    }
}

fn in_hour<R>(plan: &PlanVariant<R>) -> Option<PlanInHour> {
    let ended = |at: &Option<String>| UtcInstant::from_millis(UtcInstant::parse(at.as_deref()?).ok()?.millis()).ok();
    Some(PlanInHour {
        native_id: plan.native_id().into(),
        runs: plan.executions,
        elapsed_ms: plan.total_time_ms,
        cpu_ms: plan.cpu_time_ms,
        logical_reads: plan.logical_reads,
        first: ended(&plan.first_seen)?,
        last: ended(&plan.last_seen)?,
        is_forced: plan.is_forced,
    })
}

/// Both are from the same history at different times.
pub(super) fn join(known: &mut PlansOfQueries, others: PlansOfQueries) {
    let both = |one: Option<f64>, other: Option<f64>| Some(one? + other?);
    for (query, plans) in others {
        let known = known.entry(query).or_default();
        for (id, other) in plans {
            match known.entry(id) {
                Entry::Vacant(place) => {
                    place.insert(other);
                }
                Entry::Occupied(mut place) => {
                    let plan = place.get_mut();
                    plan.runs += other.runs;
                    plan.elapsed_ms += other.elapsed_ms;
                    plan.cpu_ms = both(plan.cpu_ms, other.cpu_ms);
                    plan.logical_reads = both(plan.logical_reads, other.logical_reads);
                    plan.is_forced = plan.is_forced.zip(other.is_forced).map(|(one, other)| one || other);
                    if other.first < plan.first {
                        plan.first = other.first;
                    }
                    if other.last > plan.last {
                        plan.last = other.last;
                    }
                }
            }
        }
    }
}

/// The plans of each query on the page, with their runs in the day before it, by the ID of the query.
pub fn plans_of_day<P, C, V, W>(
    page: &HourPage,
    earlier: &EarlierPages,
    queries: &[QueryStat<P, C, V, W>],
) -> BTreeMap<String, Vec<PlanVariant>> {
    let window = HeavyHour::LIMIT.window(page.hour);
    let is_before = |hour: &&HourPage| {
        // Another part of the same hour counts too.
        let in_time = window.iter().any(|before| before == hour.hour)
            && (hour.hour != page.hour || !hour.covered.overlaps(&page.covered));
        in_time && (&hour.scope, &hour.source, &hour.epoch) == (&page.scope, &page.source, &page.epoch)
    };
    let mut day = page.plans.clone();
    for hour in earlier.hours.iter().filter(is_before) {
        let of_page = hour.plans.iter().filter(|(query, _)| page.plans.contains_key(*query));
        join(&mut day, of_page.map(|(query, plans)| (query.clone(), plans.clone())).collect());
    }
    let of = |query: &QueryStat<P, C, V, W>| {
        let plans = day.get(&Digest::parse(&query.id).ok()?)?;
        Some((query.id.clone(), plans.iter().map(|(id, plan)| variant(query, id, plan)).collect()))
    };
    queries.iter().filter_map(of).collect()
}

/// The page has only the number of the plan. The rest of its identity stays with the hour that it ran in.
fn variant<P, C, V, W>(query: &QueryStat<P, C, V, W>, id: &Digest, plan: &PlanInHour) -> PlanVariant {
    let identity = |query: &culprit_model::NativeQueryIdentity| NativePlanIdentity {
        plan_id: plan.native_id.clone(),
        query: query.clone(),
        qualifiers: BTreeMap::new(),
    };
    PlanVariant {
        native_identity: query.native_identity.as_ref().map(identity),
        id: id.as_str().into(),
        executions: plan.runs,
        total_time_ms: plan.elapsed_ms,
        mean_time_ms: plan.elapsed_ms / plan.runs,
        first_seen: Some(plan.first.as_str().into()),
        last_seen: Some(plan.last.as_str().into()),
        is_forced: plan.is_forced,
        min_time_ms: None,
        max_time_ms: None,
        stddev_time_ms: None,
        compiled: None,
        cpu_time_ms: plan.cpu_ms,
        logical_reads: plan.logical_reads,
        page_server_reads: None,
    }
}

/// No later hour is compared with the plans of the hours before this one.
pub fn first_hour_with_plans(newest: UtcHour) -> UtcHour {
    let window = HeavyHour::LIMIT.window(newest);
    window.before.earlier(window.hours.into())
}

#[cfg(test)]
mod tests;
