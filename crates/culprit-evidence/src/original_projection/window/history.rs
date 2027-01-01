//! A measured history keeps its full denominator even when some application statements
//! cannot be shown. Only an authenticated native binding may identify a statement or plan.
use super::{
    MeasuredWorkload, OriginalProjection, Population, PreparedPopulation, Query, hours, invalid,
    populations::NativeRows,
};
use crate::original_projection::waits::WaitProjection;
use culprit_model::{
    Result, TelemetryInterval,
    derived_diagnosis::{
        CollectedAnalysisLimit as Limit, CollectedAnalysisLimitation as Limitation, CollectedQueryInput,
        CollectedQueryPopulation, LimitedPart, runtime::CapturedTotals,
    },
    identity::NativePlanIdentity,
    locate_error,
    plan::{DefinitionPayload, NativePlanFacts, PlanWire},
    runtime_measurement::{RuntimeMeasurement, RuntimePageStatistics, StatementReferences},
    waits::WaitStat,
    workload::{
        PlanHistory, PlanHistoryKind, PlanVariant, QueryStat, StatementOrigin, Workload,
        family::{RecordedInterval, RecordedPeriod},
        share::RecognizedStatements,
    },
};
use culprit_protocol::{
    QueryExecutionPopulation, TelemetryStream,
    own_remote_reads::{OwnRemoteReads, RuntimeRow, Summarizer, summarizer},
    query_definitions::{PlanDefinition, QueryDefinition},
};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub mod index;
mod measurements;
mod query;
pub use query::read_plan;
mod recorded;

use recorded::{Measurement, recorded};

/// A present but empty counter does not establish a measured variant.
pub(super) fn executed<Pages>(row: &RuntimeMeasurement<Pages>) -> bool {
    row.executions.exact_count().is_some_and(|count| count > 0)
}

/// Record the provenance of the selected variant, even if its plan text is unavailable.
pub(super) fn plan_history<P>(source: &str, plan_id: Option<&str>) -> Option<PlanHistory<P>> {
    let id = plan_id?;
    Some(PlanHistory {
        source: culprit_model::LocalizedText::engine(source.to_owned()),
        kind: PlanHistoryKind::Workload,
        note: culprit_model::LocalizedText::new(culprit_model::message!("engine.collected_analysis.plan_population")),
        captured_plan_id: Some(id.to_owned()),
        captured_plan: None,
    })
}

#[derive(Clone, Copy)]
pub(super) struct Plan<'a> {
    pub identity: &'a NativePlanIdentity,
    pub id: &'a str,
    pub payload: &'a DefinitionPayload,
}

impl<'a> From<&'a PlanDefinition> for Plan<'a> {
    fn from(definition: &'a PlanDefinition) -> Self {
        Self { id: &definition.id, identity: &definition.identity, payload: &definition.plan }
    }
}

pub(super) struct BoundDefinitions<'a> {
    pub query: Option<&'a QueryDefinition>,
    pub plan: Option<Plan<'a>>,
}

struct ReadProjection<Row, Pages, R> {
    rules: culprit_model::derived_diagnosis::runtime::MeasurementRules,
    /// Chosen once for all populations in a capture.
    remote: Summarizer<Row, Pages, R>,
}

struct NativeGroup<'a, Row, Pages> {
    rows: Vec<RuntimeRow<'a, Row, Pages>>,
    query: &'a QueryDefinition,
    plan: Option<Plan<'a>>,
    references: StatementReferences,
}

type Groups<'a, Row, Pages> = BTreeMap<String, BTreeMap<String, NativeGroup<'a, Row, Pages>>>;

/// The same registered history domain supplies both the source records and the
/// concrete workload used for individual and multi-interval analysis.
pub type HistoryPlan<D> = PlanWire<<D as index::HistoryDomain>::PlanFacts>;
pub type HistoryWorkload<D> = MeasuredWorkload<
    HistoryPlan<D>,
    <D as index::HistoryDomain>::Costs,
    <<D as index::HistoryDomain>::RemoteReads as OwnRemoteReads>::Summary,
    <D as index::HistoryDomain>::Wait,
>;
pub type HistoryPopulation<D> = PreparedPopulation<HistoryWorkload<D>>;

impl<'a, D: index::HistoryDomain> index::QueryHistory<'a, D> {
    /// Each population is built from this capture's index. Only the admitted plan
    /// parser, the ranking and the native page metric projection belong to the host.
    pub fn prepare(
        &self,
        owner: culprit_model::Engine,
        parse: impl Fn(&str) -> Result<Option<HistoryPlan<D>>>,
        rank: impl Fn(RecordedInterval<'_>) -> Option<RecognizedStatements>,
    ) -> Result<impl Iterator<Item = Result<HistoryPopulation<D>>>> {
        culprit_model::engine_access::EngineAccess::admitted(owner).require_owner(&self.database().engine)?;
        let reads = ReadProjection {
            rules: culprit_model::derived_diagnosis::runtime::MeasurementRules::for_engine(owner),
            remote: summarizer::<D::RemoteReads, _>(&owner.id()),
        };
        Ok(self
            .populations()
            .map(move |rows| rows.prepare(self.original(), |references| self.join(references), &parse, &rank, &reads)))
    }
}

impl<'a, Row, Pages: RuntimePageStatistics> NativeRows<'a, Row, Pages> {
    fn prepare<F, C, R, W>(
        &self,
        capture: &OriginalProjection<'_, Row>,
        resolve: impl Fn(&StatementReferences) -> Result<BoundDefinitions<'a>>,
        parse: impl Fn(&str) -> Result<Option<PlanWire<F>>>,
        rank: impl Fn(RecordedInterval<'_>) -> Option<RecognizedStatements>,
        reads: &ReadProjection<Row, Pages, R>,
    ) -> Result<Population<PlanWire<F>, C, R, W>>
    where
        Row: culprit_protocol::RetainedRecord,
        F: NativePlanFacts,
        W: From<WaitStat>,
    {
        let source = self.source;
        let history = source.history;
        let mut prepared = PreparedPopulation {
            population: self.population.clone(),
            totals: None,
            workload: None,
            ranked: None,
            without_text: None,
            query_inputs: vec![],
            partial: !capture.is_read_complete(),
            limitations: Vec::new(),
        };
        let limitations = &mut prepared.limitations;
        if self.population == CollectedQueryPopulation::Unknown {
            limitations.push(Limitation::new(None, Limit::ExecutionPopulationUnknown));
            prepared.partial = true;
            return Ok(prepared);
        }
        prepared.partial |=
            history.population_catalog.as_ref().is_some_and(|catalog| !catalog.has_complete_membership());
        // Missing runtime or unresolved references withhold the denominator. An unread
        // definition body does not erase the cost of its measured executions.
        if crate::original_projection::references::stream_complete(capture, TelemetryStream::QueryRuntime) {
            prepared.totals = CapturedTotals::from_measurements(
                &history.interval,
                self.runtime.iter().map(|(_, row)| *row),
                reads.rules,
                |references| Ok(resolve(references)?.query.map(|query| query.origin)),
            )?;
        } else {
            prepared.partial = true;
            if self.runtime.is_empty() {
                limitations.push(Limitation::new(None, Limit::RuntimeDenominatorUnavailable));
            }
        }
        let groups = self.group(&resolve, limitations, &mut prepared.partial)?;
        let mut queries = BTreeMap::new();
        let inputs = &mut prepared.query_inputs;
        let mut runtime_plans = BTreeSet::new();
        for (id, plans) in groups {
            let groups = plans.values().collect::<Vec<_>>();
            match query::project(source.name, &history.interval, &id, &groups, &parse, reads, limitations)? {
                Some(query) => {
                    inputs.push(CollectedQueryInput {
                        query_id: id.clone(),
                        references: common_references(&groups)?,
                        measurements: groups
                            .iter()
                            .flat_map(|group| &group.rows)
                            .map(|(_, row)| row.key.clone())
                            .collect(),
                    });
                    for (plan, group) in &plans {
                        if group.rows.iter().any(|(_, row)| executed(row)) {
                            runtime_plans.insert((id.clone(), plan.clone()));
                        }
                    }
                    queries.insert(id, query);
                }
                None => prepared.partial = true,
            }
        }
        let mut native_waits = BTreeMap::<String, Vec<_>>::new();
        let mut recorded_waits = Vec::new();
        let mut wait_joins_complete = true;
        for &(record, wait) in &self.waits {
            if resolve(&wait.key.references)?.query.is_some_and(|query| query.origin.excludes_application_work()) {
                continue;
            }
            recorded_waits.push(wait);
            let key = source.group_key(&wait.key, &self.population)?;
            if !runtime_plans.contains(&(key.clone(), source.plan_key(&wait.key.references)?)) {
                limitations.push(Limitation::of_row(record.record_id.clone(), Limit::WaitWithoutRuntime));
                wait_joins_complete = false;
                prepared.partial = true;
                continue;
            }
            native_waits.entry(key).or_default().push((record, wait));
        }
        let waits = WaitProjection::new(capture, history.waits.as_ref(), wait_joins_complete, limitations);
        let unlisted = history.unlisted_of(native_population(&self.population));
        prepared.totals =
            prepared.totals.map(|totals| totals.with_waits(waits.recorded(recorded_waits)).with_unlisted(unlisted));
        for (id, query) in &mut queries {
            prepared.partial |=
                waits.apply(query, native_waits.get(id).map(Vec::as_slice).unwrap_or_default(), limitations);
        }
        prepared.workload = workload(
            source.name,
            &history.interval,
            &self.population,
            prepared.totals.as_ref(),
            queries.into_values().collect(),
            limitations,
        )?;
        if let Some(work) = prepared.totals.as_ref().and_then(CapturedTotals::work)
            && let Some(recorded) = recorded(
                RecordedPeriod::one(history.interval.clone(), work),
                unlisted.cloned(),
                self.runtime
                    .iter()
                    .map(|(_, row)| Measurement::Runtime(*row))
                    .chain(self.waits.iter().map(|(_, wait)| Measurement::Wait(wait))),
                &resolve,
                reads.rules,
                |rows| waits.recorded(rows),
            )?
        {
            let queries: Vec<_> = recorded.queries.iter().map(|query| query.query).collect();
            if let Some(found) = rank(recorded) {
                let ids: HashMap<_, _> = queries.into_iter().zip(found.ids).collect();
                prepared.without_text = found.without_text;
                match &mut prepared.workload {
                    Some(workload) => {
                        for query in &mut workload.queries {
                            query.statement =
                                query.native_identity.as_ref().and_then(|native| ids.get(native)?.clone());
                        }
                        workload.contributors = Some(found.ranked);
                    }
                    None => prepared.ranked = Some(found.ranked),
                }
            }
        }
        Ok(prepared)
    }

    fn group(
        &self,
        resolve: impl Fn(&StatementReferences) -> Result<BoundDefinitions<'a>>,
        limitations: &mut Vec<Limitation>,
        partial: &mut bool,
    ) -> Result<Groups<'a, Row, Pages>> {
        let mut groups = Groups::new();
        for &(record, runtime) in &self.runtime {
            let mut omit = |reason| {
                limitations.push(Limitation::of_row(record.record_id.clone(), reason));
                *partial = true;
            };
            let joined = resolve(&runtime.key.references)?;
            let Some(query) = joined.query else {
                omit(Limit::MissingQueryDefinition);
                continue;
            };
            match query.origin {
                StatementOrigin::Application => (),
                origin if origin.excludes_application_work() => continue,
                _ => {
                    omit(Limit::UnknownStatementOrigin);
                    continue;
                }
            }
            if !query.sql.is_available() {
                omit(Limit::QueryTextUnavailable);
                continue;
            }
            if runtime.key.references.plan.is_some() && joined.plan.is_none() {
                limitations.push(Limitation::of_row(record.record_id.clone(), Limit::MissingPlanDefinition));
            }
            let key = self.source.group_key(&runtime.key, &self.population)?;
            groups
                .entry(key)
                .or_default()
                .entry(self.source.plan_key(&runtime.key.references)?)
                .or_insert_with(|| NativeGroup {
                    rows: vec![],
                    query,
                    plan: joined.plan,
                    references: runtime.key.references.clone(),
                })
                .rows
                .push((record, runtime));
        }
        Ok(groups)
    }
}

fn native_population(population: &CollectedQueryPopulation) -> QueryExecutionPopulation<'_> {
    match population {
        CollectedQueryPopulation::Unknown => QueryExecutionPopulation::Unknown,
        CollectedQueryPopulation::Unpartitioned => QueryExecutionPopulation::Unpartitioned,
        CollectedQueryPopulation::Population { identity } => QueryExecutionPopulation::Population(identity),
    }
}

fn common_references<Row, Pages>(groups: &[&NativeGroup<'_, Row, Pages>]) -> Result<StatementReferences> {
    let Some(first) = groups.first() else { return Err(locate_error!(invalid())) };
    if groups.iter().any(|group| group.references.query != first.references.query) {
        return Err(locate_error!(invalid()));
    }
    Ok(StatementReferences {
        query: first.references.query.clone(),
        plan: (groups.len() == 1).then(|| first.references.plan.clone()).flatten(),
    })
}

fn workload<P, C, R, W>(
    source: &str,
    interval: &TelemetryInterval,
    population: &CollectedQueryPopulation,
    totals: Option<&CapturedTotals>,
    queries: Vec<Query<P, C, R, W>>,
    limitations: &mut Vec<Limitation>,
) -> Result<Option<MeasuredWorkload<P, C, R, W>>> {
    if queries.is_empty() {
        return Ok(None);
    }
    let Some(total) = totals.and_then(CapturedTotals::denominator) else {
        limitations.push(Limitation::new(None, Limit::RuntimeDenominatorUnavailable));
        return Ok(None);
    };
    let hours = hours(&interval.from, &interval.until)?;
    Ok(Some(Workload {
        population: match population {
            CollectedQueryPopulation::Population { identity } => Some(identity.clone()),
            _ => None,
        },
        population_catalog: None,
        source: source.to_owned(),
        kind: None,
        windowed: true,
        log: None,
        window_start: Some(interval.from.clone()),
        window_end: Some(interval.until.clone()),
        window_hours: Some(hours),
        total_time_ms: total.time_ms,
        total_cpu_ms: total.cpu_ms,
        total_executions: total.executions,
        query_count: total.query_count,
        recorded_totals: Some(total.recorded),
        contributors: None,
        queries,
        timeline: None,
        untracked_time_ms: None,
        hourly_time_ms: None,
        min_logged_ms: None,
        history_inputs: vec![],
        counter_set: None,
        eviction_rounds: None,
        source_label: None,
    }))
}
