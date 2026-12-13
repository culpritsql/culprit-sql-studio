//! Merge prepared disjoint populations; the original row decoder, metric conversion and pipeline stay single-owned.
use super::{
    CollectedQueryPopulation, CollectionDescription, OriginalProjection, PreparedPopulation, PublishedResourceWindow,
    Result, RetainedAccess, invalid, validation,
};
use crate::QueryStat;
use crate::evidence::NativeProjection;
use crate::retained_synthesis::collected_evidence::{groups, limit};
use culprit_evidence::original_projection::waits::merge_disjoint_waits;
use culprit_model::derived_diagnosis::CollectedAnalysisLimitation;
use culprit_model::derived_diagnosis::runtime::window::{admit_limit, combine_disjoint};
use culprit_model::derived_diagnosis::runtime::{CapturedTotals, runtime_temporary_space};
use culprit_model::derived_diagnosis::{CollectedAnalysisLimit, CollectedQueryInput};
use culprit_model::{identity::NativeIdentity, runtime_measurement::StatementReferences};
use culprit_model::{locate_error, workload::Spread};
use std::collections::BTreeMap;
mod native;

struct QueryParts {
    input: CollectedQueryInput,
    queries: Vec<QueryStat>,
}
pub(super) fn prepare(
    prepared: impl IntoIterator<Item = PreparedPopulation>,
    originals: &[&dyn OriginalProjection<NativeProjection>],
    observed: &PublishedResourceWindow,
    engine: RetainedAccess<'_>,
) -> Result<PreparedPopulation> {
    let mut prepared = prepared.into_iter();
    let first = prepared.next().ok_or_else(|| locate_error!(invalid()))?;
    let population = first.population.clone();
    let source = originals.first().ok_or_else(|| locate_error!(invalid()))?.source();
    let native = native::NativeInputs::new(originals, &population)?;
    let mut queries = BTreeMap::<String, QueryParts>::new();
    let mut totals = None;
    let mut totals_complete = true;
    let mut workload = None;
    let mut workload_complete = true;
    let mut partial = false;
    let mut limitations = Vec::new();
    for prepared in std::iter::once(first).chain(prepared) {
        if prepared.population != population {
            return Err(locate_error!(invalid()));
        }
        partial |= prepared.partial;
        for limitation in prepared.limitations {
            admit_limit(&mut limitations, limitation);
        }
        let known_empty = prepared.totals.as_ref().is_some_and(CapturedTotals::is_empty);
        workload_complete &= prepared.workload.is_some() || known_empty;
        match prepared.totals {
            Some(next) => match &mut totals {
                Some(total) => CapturedTotals::merge_disjoint(total, next)?,
                None => totals = Some(next),
            },
            None => totals_complete = false,
        }
        let mut inputs =
            prepared.query_inputs.into_iter().map(|input| (input.query_id.clone(), input)).collect::<BTreeMap<_, _>>();
        if let Some(mut next) = prepared.workload {
            for mut query in std::mem::take(&mut next.queries) {
                let mut input = inputs.remove(&query.id).ok_or_else(|| locate_error!(invalid()))?;
                let key = query_key(source, &population, &input)?;
                query.id = key.clone();
                input.query_id = key.clone();
                if let Some(group) = queries.get_mut(&key) {
                    if group.input.references.query != input.references.query {
                        return Err(locate_error!(invalid()));
                    }
                    if group.input.references.plan != input.references.plan {
                        group.input.references.plan = None;
                    }
                    group.input.measurements.extend(input.measurements);
                    group.queries.push(query);
                } else {
                    queries.insert(key, QueryParts { input, queries: vec![query] });
                }
            }
            workload.get_or_insert(next);
        }
    }
    if !totals_complete {
        totals = None;
    }
    let mut projected = Vec::new();
    let mut inputs = Vec::new();
    for (id, group) in queries {
        if let Some(mut query) = query(&id, &group, &native, source, engine, &mut limitations)? {
            partial |= merge_disjoint_waits(&mut query, &group.queries, &mut limitations)?;
            projected.push(query);
        } else {
            partial = true;
        }
        inputs.push(group.input);
    }
    if !workload_complete {
        workload = None;
    }
    if let (Some(active), Some(denominator)) = (&mut workload, totals.as_ref().and_then(CapturedTotals::denominator)) {
        active.queries = projected;
        active.total_executions = denominator.executions;
        active.total_time_ms = denominator.time_ms;
        active.total_cpu_ms = denominator.cpu_ms;
        active.query_count = denominator.query_count;
        active.window_start = Some(observed.from.clone());
        active.window_end = Some(observed.until.clone());
        active.window_hours = Some(validation::hours(&observed.from, &observed.until)?);
    } else {
        workload = None;
    }
    if workload.is_none() && totals.as_ref().is_none_or(|total| !total.is_empty()) {
        partial = true;
        admit_limit(&mut limitations, limit(None, CollectedAnalysisLimit::RuntimeDenominatorUnavailable));
    }
    Ok(PreparedPopulation { population, totals, query_inputs: inputs, workload, partial, limitations })
}
fn query_key(
    source: &CollectionDescription,
    population: &CollectedQueryPopulation,
    input: &CollectedQueryInput,
) -> Result<String> {
    let first = input.measurements.first().ok_or_else(|| locate_error!(invalid()))?;
    if input.measurements.iter().any(|key| key.cohort != first.cohort) {
        return Err(locate_error!(invalid()));
    }
    if first.cohort.is_none() && input.measurements.iter().any(|key| key.native.qualifiers != first.native.qualifiers) {
        return Err(locate_error!(invalid()));
    }
    native_query_key(source, population, &input.references, first.cohort.as_ref(), &first.native.qualifiers)
}
fn native_query_key(
    source: &CollectionDescription,
    population: &CollectedQueryPopulation,
    references: &StatementReferences,
    cohort: Option<&NativeIdentity>,
    qualifiers: &BTreeMap<String, String>,
) -> Result<String> {
    match cohort {
        Some(cohort) => source.scoped_id("collected-window-cohort-v1", &(population, &references.query, cohort)),
        None => source.scoped_id("collected-window-query-v1", &(population, references, qualifiers)),
    }
}

fn query(
    id: &str,
    group: &QueryParts,
    native: &native::NativeInputs<'_>,
    source: &CollectionDescription,
    engine: RetainedAccess<'_>,
    limitations: &mut Vec<CollectedAnalysisLimitation>,
) -> Result<Option<QueryStat>> {
    let Some(window) = combine_disjoint(id, &group.queries, limitations)? else { return Ok(None) };
    let mut query = group.queries.first().ok_or_else(|| locate_error!(invalid()))?.clone();
    query.id = id.into();
    let runtime = window.runtime;
    let Some((executions, total_time_ms, mean_time_ms)) = runtime.stats.known_runtime() else { return Ok(None) };
    query.executions = executions;
    query.total_time_ms = total_time_ms;
    query.mean_time_ms = mean_time_ms;
    query.max_time_ms = runtime.stats.max_ms;
    query.spread = Some(Spread { min_ms: runtime.stats.min_ms, ..Default::default() });
    query.cpu_time_ms = runtime.cpu;
    query.rows = runtime.rows;
    query.first_seen = runtime.first;
    query.last_seen = runtime.last;
    query.stddev_time_ms = runtime.stddev;
    query.temporary_work = runtime_temporary_space(native.runtime(id).iter().copied(), &source.source);
    query.plans = window.plans;
    let selected = query.plans.first();
    query.plan_id = selected.map(|plan| plan.id.clone());
    query.native_plan_identity = selected.and_then(|plan| plan.native_identity.clone());
    let definition = selected.and_then(|selected| native.plan(&selected.id));
    query.plan = groups::plan(definition, engine, limitations)?;
    if let Some(history) = &mut query.plan_history {
        history.captured_plan_id = query.plan_id.clone();
        history.captured_plan = None;
    }
    Ok(Some(query))
}
