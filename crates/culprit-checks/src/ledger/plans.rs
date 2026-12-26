//! How the plans of each query ran. The plan that a slower one replaced has mostly run in an earlier hour, so the hours of
//! a day are looked at together.
use super::{DAYS_WITH_HOURS, HeavyHour, heavy_hour::database_key};
use culprit_check_kit::{DAYS_WITH_A_REPLACED_PLAN, PlansOfDay};
use culprit_model::{
    Digest, NativePlanIdentity, UtcInstant,
    ledger::{EarlierPages, HourPage, LastingQueryIds, OlderHours, PlanInHour, PlansOfQueries, UtcHour},
    workload::{PlanVariant, QueryStat, share::WorkMeasure},
};
use std::collections::{BTreeMap, btree_map::Entry};

/// Of the time of an hour. No limit is about less, and at most a thousand queries can have as much.
const LEAST_SHARE: f64 = 0.001;
/// A page whose space is needed for something else keeps the plans of the queries that took most of its hour.
const MOST_QUERIES: usize = 16;
/// How long a replaced plan stays is how long its hour does.
const _: () = assert!(DAYS_WITH_HOURS > DAYS_WITH_A_REPLACED_PLAN);

/// Puts the plans of the queries that took enough of the hour on its page. If one plan of a query can't be described, none
/// is kept: it could be the one that ran beside the others.
pub fn keep_plans<P, C, R, W>(
    page: &mut HourPage,
    queries: &[QueryStat<P, C, PlanVariant<R>, W>],
    ids: &LastingQueryIds,
) {
    let Some(whole) = page.entries.get(&database_key(WorkMeasure::Elapsed)).map(|whole| whole.size()) else { return };
    for query in queries {
        let plans = query.workload_plans();
        let elapsed: f64 = plans.iter().map(|plan| plan.total_time_ms).sum();
        if plans.is_empty() || elapsed <= 0.0 || elapsed < whole * LEAST_SHARE {
            continue;
        }
        let described: Option<BTreeMap<_, _>> =
            plans.iter().map(|plan| Some((Digest::parse(&plan.id).ok()?, in_hour(plan)?))).collect();
        if let (Some(id), Some(plans)) = (ids.get(&query.id), described) {
            page.plans.insert(id.clone(), plans);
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

/// Of an hour that is now a day old, only the plans stay that another one has replaced since then. A plan that got slower
/// is compared with them until the page goes. `hours` are the ones after it.
pub fn keep_replaced_plans(page: &mut HourPage, hours: &[HourPage]) {
    let mut since = page.plans.clone();
    for hour in hours.iter().filter(|hour| hour.hour > page.hour && is_same_history(hour, page)) {
        join(&mut since, plans_of(hour, &page.plans));
    }
    page.plans.retain(|query, plans| {
        let since = &since[query];
        plans.retain(|id, _| since.values().any(|other| other.first > since[id].last));
        !plans.is_empty()
    });
    keep_largest_plans(page);
}

/// All plans of a query stay, or none.
pub(super) fn keep_largest_plans(page: &mut HourPage) {
    if page.plans.len() <= MOST_QUERIES {
        return;
    }
    let elapsed = |plans: &BTreeMap<_, PlanInHour>| plans.values().map(|plan| plan.elapsed_ms).sum::<f64>();
    let mut ranked: Vec<_> = std::mem::take(&mut page.plans).into_iter().collect();
    ranked.sort_by(|(_, one), (_, other)| elapsed(other).total_cmp(&elapsed(one)));
    page.plans = ranked.into_iter().take(MOST_QUERIES).collect();
}

fn is_same_history(one: &HourPage, other: &HourPage) -> bool {
    (&one.scope, &one.source, &one.epoch) == (&other.scope, &other.source, &other.epoch)
}

/// Only of the queries that the others have.
fn plans_of(hour: &HourPage, others: &PlansOfQueries) -> PlansOfQueries {
    let of_others = hour.plans.iter().filter(|(query, _)| others.contains_key(*query));
    of_others.map(|(query, plans)| (query.clone(), plans.clone())).collect()
}

/// The plans of each query on the page, with their runs in the day before it. A plan that another one replaced has the runs
/// of its last day, however long ago that is.
pub fn plans_of_day<P, C, V, W>(
    page: &HourPage,
    earlier: &EarlierPages,
    queries: &[QueryStat<P, C, V, W>],
    ids: &LastingQueryIds,
) -> PlansOfDay {
    let window = HeavyHour::LIMIT.window(page.hour);
    let is_before = |hour: &&HourPage| {
        // Another part of the same hour counts too.
        let in_time = window.iter().any(|before| before == hour.hour)
            && (hour.hour != page.hour || !hour.covered.overlaps(&page.covered));
        in_time && is_same_history(hour, page)
    };
    let mut day = page.plans.clone();
    for hour in earlier.hours.iter().filter(is_before) {
        join(&mut day, plans_of(hour, &page.plans));
    }
    let is_own =
        |older: &&OlderHours| (&older.scope, &older.source, &older.epoch) == (&page.scope, &page.source, &page.epoch);
    for (query, plans) in earlier.older.iter().filter(is_own).flat_map(|older| &older.plans) {
        // The plan of now has the runs of this day, also if another one replaced it once and it came back.
        let newest = day.get(query).and_then(|plans| plans.iter().max_by_key(|(_, plan)| plan.last.clone()));
        let Some(newest) = newest.map(|(id, _)| id.clone()) else { continue };
        let ran_beside = |plan: &PlanInHour| {
            plans.get(&newest).is_some_and(|other| other.first <= plan.last && plan.first <= other.last)
        };
        let replaced = plans.iter().filter(|(id, plan)| **id != newest && !ran_beside(plan));
        let replaced = replaced.map(|(id, plan)| (id.clone(), plan.clone())).collect();
        join(&mut day, [(query.clone(), replaced)].into());
    }
    let of = |query: &QueryStat<P, C, V, W>| {
        let plans = day.get(ids.get(&query.id)?)?;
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

/// Of the hours before this one, a later hour is only compared with the plans that were replaced.
pub fn first_hour_with_plans(newest: UtcHour) -> UtcHour {
    let window = HeavyHour::LIMIT.window(newest);
    window.before.earlier(window.hours.into())
}

#[cfg(test)]
mod tests;
