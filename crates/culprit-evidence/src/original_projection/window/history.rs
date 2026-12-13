//! A measured history keeps its full denominator even when some application statements
//! cannot be shown. Only an authenticated native binding may identify a statement or plan.
use super::{
    OriginalProjection, OriginalProjectionTypes, Population, PreparedPopulation, hours, invalid, merge::QuerySource,
    populations::NativeRows,
};
use crate::original_projection::waits::WaitProjection;
use culprit_model::{
    Result, TelemetryInterval,
    derived_diagnosis::{
        CollectedAnalysisLimit as Limit, CollectedAnalysisLimitation as Limitation, CollectedQueryInput,
        CollectedQueryPopulation, runtime::CapturedTotals,
    },
    identity::{NativePlanIdentity, NativeQueryIdentity},
    locate_error,
    native_counters::exact_count,
    plan::{DefinitionPayload, NativePlanFacts, PlanWire},
    runtime_measurement::{NativeMeasurementKey, RuntimeMeasurement, RuntimePageStatistics, StatementReferences},
    waits::WaitStat,
    workload::{PlanVariant, QueryStat, QueryVariantFamily, StatementOrigin, Workload},
};
use culprit_protocol::{ExportedRecord, QueryHistoryDescription, TelemetryStream};
use std::collections::{BTreeMap, BTreeSet};

mod query;

/// Only fields used by the projection are borrowed from the resolved definition.
#[derive(Clone, Copy)]
pub struct Statement<'a> {
    pub identity: &'a NativeQueryIdentity,
    pub origin: StatementOrigin,
    pub sql: &'a DefinitionPayload,
    pub variant_family: Option<&'a QueryVariantFamily>,
}

#[derive(Clone, Copy)]
pub struct Plan<'a> {
    pub identity: &'a NativePlanIdentity,
    pub id: &'a str,
    pub payload: &'a DefinitionPayload,
}

pub struct BoundDefinitions<'a> {
    pub query: Option<Statement<'a>>,
    pub plan: Option<Plan<'a>>,
}

type RuntimeRow<'a, Row, Pages> = (&'a ExportedRecord<Row>, &'a RuntimeMeasurement<Pages>);
type RemoteSummary<Row, Pages, R> = fn(&[RuntimeRow<'_, Row, Pages>], &mut Vec<Limitation>) -> Option<Box<R>>;

struct NativeGroup<'a, Row, Pages> {
    rows: Vec<RuntimeRow<'a, Row, Pages>>,
    query: Statement<'a>,
    plan: Option<Plan<'a>>,
    references: StatementReferences,
}

type Groups<'a, Row, Pages> = BTreeMap<String, BTreeMap<String, NativeGroup<'a, Row, Pages>>>;

impl<'a, Row, Pages: RuntimePageStatistics> NativeRows<'a, Row, Pages> {
    pub fn prepare<D, F, C, R, W>(
        &self,
        capture: &dyn OriginalProjection<D>,
        source: QuerySource<'_>,
        history: &QueryHistoryDescription,
        resolve: impl Fn(&StatementReferences) -> Result<BoundDefinitions<'a>>,
        parse: impl Fn(&str) -> Result<Option<PlanWire<F>>>,
        remote: RemoteSummary<Row, Pages, R>,
    ) -> Result<Population<PlanWire<F>, C, R, W>>
    where
        D: OriginalProjectionTypes<Row = ExportedRecord<Row>>,
        F: NativePlanFacts,
        W: From<WaitStat>,
    {
        let mut prepared = PreparedPopulation {
            population: self.population.clone(),
            totals: None,
            workload: None,
            query_inputs: vec![],
            partial: !capture.is_read_complete(),
            limitations: [
                Limit::MissingCurrentServerMetadata,
                Limit::MissingSchema,
                Limit::MissingSettings,
                Limit::MissingResourceMeasurements,
            ]
            .map(|reason| Limitation::new(None, reason))
            .into(),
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
        if !capture.gaps().iter().any(|gap| gap.stream.is_none_or(|stream| stream == TelemetryStream::QueryRuntime)) {
            prepared.totals = CapturedTotals::from_measurements(
                &history.interval,
                self.runtime.iter().map(|(_, row)| *row),
                |references| Ok(resolve(references)?.query.map(|query| query.origin)),
            )?;
        }
        let groups = self.group(source, &history.interval, &resolve, limitations, &mut prepared.partial)?;
        let mut queries = BTreeMap::new();
        let inputs = &mut prepared.query_inputs;
        let mut runtime_plans = BTreeSet::new();
        for (id, plans) in groups {
            let groups = plans.values().collect::<Vec<_>>();
            match query::project(source.name, &history.interval, &id, &groups, &parse, remote, limitations)? {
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
                        if group.rows.iter().any(|(_, row)| exact_count(&row.executions).is_some_and(|count| count > 0))
                        {
                            runtime_plans.insert((id.clone(), plan.clone()));
                        }
                    }
                    queries.insert(id, query);
                }
                None => prepared.partial = true,
            }
        }
        let mut native_waits = BTreeMap::<String, Vec<_>>::new();
        let mut wait_joins_complete = true;
        for &(record, wait) in &self.waits {
            if resolve(&wait.key.references)?.query.is_some_and(|query| query.origin.excludes_application_work()) {
                continue;
            }
            let key = source.group_key(&history.interval, &wait.key, &self.population)?;
            if !runtime_plans.contains(&(key.clone(), source.plan_key(&wait.key.references)?)) {
                limitations.push(Limitation::new(record.record_id.clone(), Limit::WaitWithoutRuntime));
                wait_joins_complete = false;
                prepared.partial = true;
                continue;
            }
            native_waits.entry(key).or_default().push((record, wait));
        }
        let waits = WaitProjection::new(capture, history.waits.as_ref(), wait_joins_complete, limitations);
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
        Ok(prepared)
    }

    fn group(
        &self,
        source: QuerySource<'_>,
        interval: &TelemetryInterval,
        resolve: impl Fn(&StatementReferences) -> Result<BoundDefinitions<'a>>,
        limitations: &mut Vec<Limitation>,
        partial: &mut bool,
    ) -> Result<Groups<'a, Row, Pages>> {
        let mut groups = Groups::new();
        for &(record, runtime) in &self.runtime {
            let mut omit = |reason| {
                limitations.push(Limitation::new(record.record_id.clone(), reason));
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
                limitations.push(Limitation::new(record.record_id.clone(), Limit::MissingPlanDefinition));
            }
            let key = source.group_key(interval, &runtime.key, &self.population)?;
            groups
                .entry(key)
                .or_default()
                .entry(source.plan_key(&runtime.key.references)?)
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

impl QuerySource<'_> {
    fn group_key(
        &self,
        interval: &TelemetryInterval,
        key: &NativeMeasurementKey,
        population: &CollectedQueryPopulation,
    ) -> Result<String> {
        match &key.cohort {
            Some(cohort) => {
                self.scoped_id("collected-query-cohort-v2", &(interval, population, &key.references.query, cohort))
            }
            None => self.scoped_id(
                "collected-query-group-v3",
                &(interval, population, &key.references, &key.native.qualifiers),
            ),
        }
    }

    fn plan_key(&self, references: &StatementReferences) -> Result<String> {
        self.scoped_id("collected-runtime-plan-v1", references)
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
    queries: Vec<QueryStat<P, C, PlanVariant<R>, W>>,
    limitations: &mut Vec<Limitation>,
) -> Result<Option<Workload<P, C, PlanVariant<R>, W>>> {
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
        queries,
        timeline: None,
        untracked_time_ms: None,
        hourly_time_ms: None,
        min_logged_ms: None,
        history_inputs: vec![],
        counter_set: None,
        source_label: None,
    }))
}
