//! One window is a series of admitted populations. Retain the full measured denominator
//! even when the query projection could not disclose every contributing statement.
use super::{
    NativeQuery, Population, PreparedPopulation, Query,
    history::{
        self, Plan,
        index::{HistoryDomain, QueryHistory},
    },
    hours, invalid,
    scope::QuerySource,
};
use crate::original_projection::waits::merge_disjoint_waits;
use culprit_model::{
    Result,
    derived_diagnosis::{
        CollectedAnalysisLimit, CollectedAnalysisLimitation as Limitation, CollectedQueryInput,
        CollectedQueryPopulation,
        runtime::{
            CapturedTotals, runtime_temporary_space,
            window::{admit_limit, combine_disjoint},
        },
    },
    locate_error,
    plan::{NativePlanFacts, PlanWire},
    runtime_measurement::{RuntimeMeasurement, RuntimePageStatistics},
    waits::{RecordedWait, WaitStat},
    workload::{PlanVariant, Spread},
};
use culprit_protocol::{PublishedResourceWindow, own_remote_reads::OwnRemoteReads};
use std::collections::{BTreeMap, HashMap};

struct QueryParts<Q> {
    input: CollectedQueryInput,
    queries: Vec<Q>,
}

type Groups<P, C, R, W> = BTreeMap<String, QueryParts<Query<P, C, R, W>>>;

/// Bodies belong to measured variants of this query and cohort only. A matching
/// definition in a different population or under a withheld query is not evidence.
struct QueryRows<'a, Pages> {
    measurements: Vec<&'a RuntimeMeasurement<Pages>>,
    plans: BTreeMap<&'a str, Plan<'a>>,
}

impl<'a, Pages> QueryRows<'a, Pages> {
    fn new() -> Self {
        Self { measurements: Vec::new(), plans: BTreeMap::new() }
    }

    fn admit(&mut self, plan: Plan<'a>) -> Result<()> {
        let known = self.plans.entry(plan.id).or_insert(plan);
        if known.identity != plan.identity {
            return Err(locate_error!(invalid()));
        }
        if !known.payload.is_available() && plan.payload.is_available() {
            *known = plan;
        }
        Ok(())
    }

    fn definition<R>(&self, variant: &PlanVariant<R>) -> Result<Plan<'a>> {
        self.plans
            .get(variant.id.as_str())
            .copied()
            .filter(|plan| Some(plan.identity) == variant.native_identity.as_ref())
            .ok_or_else(|| locate_error!(invalid()))
    }
}

pub struct WindowRuntime<'a, Pages> {
    source: QuerySource<'a>,
    population: CollectedQueryPopulation,
    runtime: BTreeMap<String, QueryRows<'a, Pages>>,
}

impl<'a, Pages: RuntimePageStatistics> WindowRuntime<'a, Pages> {
    pub fn new(source: QuerySource<'a>, population: CollectedQueryPopulation) -> Self {
        Self { source, population, runtime: BTreeMap::new() }
    }

    /// The same native key may occur in multiple captures. Join it against this
    /// receipt's admitted query inputs before combining any per-query measurements.
    pub fn include<D: HistoryDomain<RemoteReads: OwnRemoteReads<Statistics = Pages>>>(
        mut self,
        queries: &[CollectedQueryInput],
        history: &QueryHistory<'a, D>,
    ) -> Result<Self> {
        let rows = history.populations().flat_map(|population| population.runtime.iter().map(|(_, row)| *row));
        if self.source.scoped_id(culprit_protocol::CAPTURE_SCOPE_DOMAIN, &())?
            != history.original().original().source_scope_id
        {
            return Err(locate_error!(invalid()));
        }
        let mut selected = HashMap::new();
        for key in queries.iter().flat_map(|input| &input.measurements) {
            if selected.insert(key, false).is_some() {
                return Err(locate_error!(invalid()));
            }
        }
        for row in rows {
            let Some(seen) = selected.get_mut(&row.key) else { continue };
            if std::mem::replace(seen, true) {
                return Err(locate_error!(invalid()));
            }
            let key = self.source.window_key(&self.population, &row.key.references, &row.key)?;
            let query = self.runtime.entry(key).or_insert_with(QueryRows::new);
            query.measurements.push(row);
            if row.key.references.plan.is_some()
                && history::executed(row)
                && let Some(plan) = history.join(&row.key.references)?.plan
            {
                query.admit(plan)?;
            }
        }
        if selected.values().any(|seen| !seen) {
            return Err(locate_error!(invalid()));
        }
        Ok(self)
    }

    pub fn merge<F: NativePlanFacts, C: Clone, R: Clone, W: Clone + RecordedWait + From<WaitStat>>(
        self,
        prepared: impl IntoIterator<Item = Population<PlanWire<F>, C, R, W>>,
        observed: &PublishedResourceWindow,
        parse: impl Fn(&str) -> Result<Option<PlanWire<F>>>,
    ) -> Result<Population<PlanWire<F>, C, R, W>> {
        let mut queries = Groups::new();
        let mut totals = None;
        let mut totals_complete = true;
        let mut workload = None;
        let mut workload_complete = true;
        let mut partial = false;
        let mut limitations = Vec::new();
        let mut prepared = prepared.into_iter().peekable();
        if prepared.peek().is_none() {
            return Err(locate_error!(invalid()));
        }
        for part in prepared {
            if part.population != self.population {
                return Err(locate_error!(invalid()));
            }
            partial |= part.partial;
            for limitation in part.limitations {
                admit_limit(&mut limitations, limitation);
            }
            let known_empty = part.totals.as_ref().is_some_and(CapturedTotals::is_empty);
            workload_complete &= part.workload.is_some() || known_empty;
            match part.totals {
                Some(next) => match &mut totals {
                    Some(total) => CapturedTotals::merge_disjoint(total, next)?,
                    None => totals = Some(next),
                },
                None => totals_complete = false,
            }
            if let Some(mut next) = part.workload {
                self.group(&mut queries, std::mem::take(&mut next.queries), part.query_inputs)?;
                workload.get_or_insert(next);
            }
        }
        if !totals_complete {
            totals = None;
        }
        let mut projected = Vec::new();
        let mut inputs = Vec::new();
        for (id, group) in queries {
            if let Some(mut query) = self.query(&id, &group.queries, &parse, &mut limitations)? {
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
        if let (Some(active), Some(denominator)) =
            (&mut workload, totals.as_ref().and_then(CapturedTotals::denominator))
        {
            active.queries = projected;
            active.total_executions = denominator.executions;
            active.total_time_ms = denominator.time_ms;
            active.total_cpu_ms = denominator.cpu_ms;
            active.query_count = denominator.query_count;
            active.recorded_totals = Some(denominator.recorded);
            active.window_start = Some(observed.from.clone());
            active.window_end = Some(observed.until.clone());
            active.window_hours = Some(hours(&observed.from, &observed.until)?);
        } else {
            workload = None;
        }
        if workload.is_none() && totals.as_ref().is_none_or(|total| !total.is_empty()) {
            partial = true;
            admit_limit(&mut limitations, Limitation::new(None, CollectedAnalysisLimit::RuntimeDenominatorUnavailable));
        }
        Ok(PreparedPopulation {
            population: self.population.clone(),
            totals,
            query_inputs: inputs,
            workload,
            // The statements of a window are ranked over all its intervals, and not here.
            ranked: None,
            without_text: None,
            partial,
            limitations,
        })
    }

    fn group<P, C, R, W>(
        &self,
        groups: &mut Groups<P, C, R, W>,
        queries: Vec<Query<P, C, R, W>>,
        inputs: Vec<CollectedQueryInput>,
    ) -> Result<()> {
        let mut by_id = inputs.into_iter().map(|input| (input.query_id.clone(), input)).collect::<BTreeMap<_, _>>();
        for mut query in queries {
            let mut input = by_id.remove(&query.id).ok_or_else(|| locate_error!(invalid()))?;
            let key = self.source.query_key(&self.population, &input)?;
            query.id = key.clone();
            input.query_id = key.clone();
            if let Some(group) = groups.get_mut(&key) {
                if group.input.references.query != input.references.query {
                    return Err(locate_error!(invalid()));
                }
                if group.input.references.plan != input.references.plan {
                    group.input.references.plan = None;
                }
                group.input.measurements.extend(input.measurements);
                group.queries.push(query);
            } else {
                groups.insert(key, QueryParts { input, queries: vec![query] });
            }
        }
        Ok(())
    }

    fn query<F: NativePlanFacts, C: Clone, R: Clone, W: Clone>(
        &self,
        id: &str,
        parts: &[NativeQuery<F, C, R, W>],
        parse: impl Fn(&str) -> Result<Option<PlanWire<F>>>,
        limitations: &mut Vec<Limitation>,
    ) -> Result<Option<NativeQuery<F, C, R, W>>> {
        let Some(window) = combine_disjoint(id, parts, limitations)? else { return Ok(None) };
        let mut query = parts.first().ok_or_else(|| locate_error!(invalid()))?.clone();
        query.id = id.into();
        query.statement = unanimous(parts.iter().map(|part| part.statement.clone()));
        let runtime = window.runtime;
        let Some((executions, total_time_ms, mean_time_ms)) = runtime.stats.known_runtime() else { return Ok(None) };
        query.executions = executions;
        query.total_time_ms = total_time_ms;
        query.mean_time_ms = mean_time_ms;
        query.max_time_ms = runtime.stats.max_ms;
        query.spread = Some(Spread { min_ms: runtime.stats.min_ms, ..Default::default() });
        query.cpu_time_ms = runtime.cpu;
        query.rows = runtime.rows;
        query.logical_reads = runtime.logical_reads;
        query.physical_reads = runtime.physical_reads;
        query.first_seen = runtime.first;
        query.last_seen = runtime.last;
        query.stddev_time_ms = runtime.stddev;
        let rows = self.runtime.get(id).ok_or_else(|| locate_error!(invalid()))?;
        query.temporary_work = runtime_temporary_space(rows.measurements.iter().copied(), self.source.name);
        query.plans = window.plans;
        let selected = query.plans.first();
        query.plan_id = selected.map(|plan| plan.id.clone());
        query.native_plan_identity = selected.and_then(|plan| plan.native_identity.clone());
        query.plan = match selected {
            Some(plan) => rows.definition(plan)?.parse(parse, limitations)?,
            None => None,
        };
        query.plan_history = history::plan_history(self.source.name, query.plan_id.as_deref());
        Ok(Some(query))
    }
}

/// What every interval of a window says. If two say different things, neither of them speaks for the window.
fn unanimous<T: PartialEq>(answers: impl IntoIterator<Item = Option<T>>) -> Option<T> {
    let mut answers = answers.into_iter();
    let first = answers.next()??;
    answers.all(|answer| answer.as_ref() == Some(&first)).then_some(first)
}

#[test]
fn a_window_only_says_what_all_its_intervals_say() {
    assert_eq!(unanimous([Some(1)]), Some(1));
    assert_eq!(unanimous([Some(1), Some(1)]), Some(1));
    assert_eq!(unanimous([Some(1), Some(1), Some(2)]), None);
    assert_eq!((unanimous([Some(1), None]), unanimous([None, Some(1)])), (None, None));
    assert_eq!(unanimous::<u8>([]), None);
}
