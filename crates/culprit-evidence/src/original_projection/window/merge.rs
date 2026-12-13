//! One window is a series of admitted populations. Retain the full measured denominator
//! even when the query projection could not disclose every contributing statement.
use super::{Population, PreparedPopulation, Query, hours, invalid};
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
    runtime_measurement::{NativeMeasurementKey, RuntimeMeasurement, RuntimePageStatistics, StatementReferences},
    waits::{RecordedWait, WaitStat},
    workload::Spread,
};
use culprit_protocol::{CollectedWindowInput, CollectionTarget, PublishedResourceWindow, SourcePartition};
use std::collections::{BTreeMap, HashMap};

/// The captured namespace of a native history interval. No connection alias or
/// observation clock can establish membership in a query group.
#[derive(Clone, Copy)]
pub struct QuerySource<'a> {
    pub target: &'a CollectionTarget,
    pub partition: &'a SourcePartition,
    pub name: &'a str,
}

impl QuerySource<'_> {
    pub(super) fn scoped_id(&self, domain: &str, identity: &impl serde::Serialize) -> Result<String> {
        if !self.partition.is_valid_for(self.target) {
            return Err(locate_error!(invalid()));
        }
        self.partition.scoped_id(domain, self.target, self.name, identity)
    }

    fn window_key(
        &self,
        population: &CollectedQueryPopulation,
        references: &StatementReferences,
        key: &NativeMeasurementKey,
    ) -> Result<String> {
        match &key.cohort {
            Some(cohort) => self.scoped_id("collected-window-cohort-v1", &(population, &references.query, cohort)),
            None => self.scoped_id("collected-window-query-v1", &(population, references, &key.native.qualifiers)),
        }
    }

    fn query_key(&self, population: &CollectedQueryPopulation, input: &CollectedQueryInput) -> Result<String> {
        let first = input.measurements.first().ok_or_else(|| locate_error!(invalid()))?;
        if input.measurements.iter().any(|key| {
            key.cohort != first.cohort
                || key.references.query != input.references.query
                || (first.cohort.is_none()
                    && (key.native.qualifiers != first.native.qualifiers || key.references != input.references))
        }) {
            return Err(locate_error!(invalid()));
        }
        self.window_key(population, &input.references, first)
    }
}

struct QueryParts<Q> {
    input: CollectedQueryInput,
    queries: Vec<Q>,
}

type Groups<P, C, R, W> = BTreeMap<String, QueryParts<Query<P, C, R, W>>>;

pub struct WindowRuntime<'a, Pages> {
    source: QuerySource<'a>,
    population: CollectedQueryPopulation,
    runtime: BTreeMap<String, Vec<&'a RuntimeMeasurement<Pages>>>,
}

impl<'a, Pages: RuntimePageStatistics> WindowRuntime<'a, Pages> {
    pub fn new(source: QuerySource<'a>, population: CollectedQueryPopulation) -> Self {
        Self { source, population, runtime: BTreeMap::new() }
    }

    /// The same native key may occur in multiple captures. Join it against this
    /// receipt's admitted query inputs before combining any per-query measurements.
    pub fn include(
        mut self,
        input: &CollectedWindowInput,
        rows: impl IntoIterator<Item = &'a RuntimeMeasurement<Pages>>,
    ) -> Result<Self> {
        if self.source.scoped_id("outbox-source-v1", &())? != input.original.source_scope_id {
            return Err(locate_error!(invalid()));
        }
        let mut selected = HashMap::new();
        for key in input.queries.iter().flat_map(|input| &input.measurements) {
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
            self.runtime.entry(key).or_default().push(row);
        }
        if selected.values().any(|seen| !seen) {
            return Err(locate_error!(invalid()));
        }
        Ok(self)
    }

    pub fn merge<P: Clone, C: Clone, R: Clone, W: Clone + RecordedWait + From<WaitStat>>(
        self,
        prepared: impl IntoIterator<Item = Population<P, C, R, W>>,
        observed: &PublishedResourceWindow,
        bind_plan: impl Fn(&str, &mut Vec<Limitation>) -> Result<Option<P>>,
    ) -> Result<Population<P, C, R, W>> {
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
            if let Some(mut query) = self.query(&id, &group.queries, &bind_plan, &mut limitations)? {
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

    fn query<P: Clone, C: Clone, R: Clone, W: Clone>(
        &self,
        id: &str,
        parts: &[Query<P, C, R, W>],
        bind_plan: impl Fn(&str, &mut Vec<Limitation>) -> Result<Option<P>>,
        limitations: &mut Vec<Limitation>,
    ) -> Result<Option<Query<P, C, R, W>>> {
        let Some(window) = combine_disjoint(id, parts, limitations)? else { return Ok(None) };
        let mut query = parts.first().ok_or_else(|| locate_error!(invalid()))?.clone();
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
        let rows = self.runtime.get(id).ok_or_else(|| locate_error!(invalid()))?;
        query.temporary_work = runtime_temporary_space(rows.iter().copied(), self.source.name);
        query.plans = window.plans;
        let selected = query.plans.first();
        query.plan_id = selected.map(|plan| plan.id.clone());
        query.native_plan_identity = selected.and_then(|plan| plan.native_identity.clone());
        query.plan = match selected {
            Some(plan) => bind_plan(&plan.id, limitations)?,
            None => None,
        };
        if let Some(history) = &mut query.plan_history {
            history.captured_plan_id = query.plan_id.clone();
            history.captured_plan = None;
        }
        Ok(Some(query))
    }
}
