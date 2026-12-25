//! A history index belongs to one original. The native record owner supplies its
//! typed variants. The same index serves workload totals, history windows and links.
use super::super::{
    NativeInterval, hours, invalid,
    populations::{NativeRows, PopulationIndex},
    scope::QuerySource,
};
use super::{BoundDefinitions, PageSummarizer, Plan, measurements::Measurements};
use crate::{
    analytical::evidence::EvidenceDomain,
    original_projection::{
        OriginalProjection,
        finding::{FindingEvidence, FindingLinks},
        references::verified_range,
    },
};
use culprit_model::{
    Error, Result,
    derived_diagnosis::{CollectedQueryInput, CollectedQueryPopulation, DerivedPlanLink},
    error_detail::DeliveryProblem,
    finding::QueryRef,
    identity::{DatabaseIdentity, NativeIdentity},
    locate_error,
    plan::{DefinitionPayload, PayloadUnavailable},
    runtime_measurement::{RuntimeMeasurement, RuntimePageStatistics, StatementReferences, WaitMeasurement},
    workload::family::{FamilyMember, StatementFamily},
};
use culprit_protocol::{
    CollectionTarget, DiagnosticEvidenceRef,
    derived_diagnosis::{
        DefinedQuery,
        participants::{
            DerivedHistoryMatch, DerivedHistoryPlan, DerivedParticipant, DerivedStatement, DerivedStatementIdentity,
            DerivedWhen,
        },
    },
    query_definitions::{DefinitionSource, PlanDefinition, QueryDefinition, StatementReferencesExt},
};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, HashMap},
};

/// Identifying a native interval does not require opening its records.
pub trait HistorySource: EvidenceDomain {
    fn query_source(source: &Self::Source) -> Result<Option<QuerySource<'_>>>;
}

pub trait HistoryDomain: HistorySource<Source: DefinitionSource + 'static, Row: 'static> {
    type Pages: RuntimePageStatistics + 'static;
    type PlanFacts: culprit_model::plan::NativePlanFacts;
    type Costs: Clone + serde::Serialize;
    type PageSummary: Clone + serde::Serialize;
    type Wait: Clone + culprit_model::waits::RecordedWait + From<culprit_model::waits::WaitStat> + serde::Serialize;
    fn page_summarizer(owner: culprit_model::Engine) -> PageSummarizer<Self::Row, Self::Pages, Self::PageSummary>;
    fn history_row(row: &Self::Row) -> Option<HistoryRow<'_, Self::Pages>>;
}

pub enum HistoryRow<'a, Pages> {
    Query(&'a QueryDefinition),
    Plan(&'a PlanDefinition),
    Runtime(&'a RuntimeMeasurement<Pages>),
    Wait(&'a WaitMeasurement),
}

/// Available query and plan bodies occupy independent native namespaces.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub(in super::super) enum DefinitionKey<'a> {
    Query(&'a str),
    Plan(&'a str),
}

#[derive(Clone, Copy, PartialEq)]
pub(in super::super) enum DefinitionBody<'a> {
    Query(&'a QueryDefinition),
    Plan(&'a PlanDefinition),
}

pub type HistoryOriginal<'a, D> = &'a OriginalProjection<'a, <D as EvidenceDomain>::Row>;

/// Retain the exact source whose interval and row positions were qualified before
/// revision selection. Non-history originals can still supply catalog context.
pub struct HistoryInput<'a, D: HistoryDomain> {
    original: HistoryOriginal<'a, D>,
    source: QuerySource<'a>,
    database: &'a DatabaseIdentity,
}

impl<'a, D: HistoryDomain> HistoryInput<'a, D> {
    pub fn require(original: HistoryOriginal<'a, D>) -> Result<Self> {
        Self::admit(original)?.map(|(input, _)| input).ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())
    }

    pub(in super::super) fn admit(original: HistoryOriginal<'a, D>) -> Result<Option<(Self, NativeInterval)>> {
        let Some(source) = D::query_source(original.source())? else { return Ok(None) };
        let CollectionTarget::Database(database) = source.target else { return Err(locate_error!(invalid())) };
        if !source.target.is_valid() || !source.history.is_valid() {
            return Err(locate_error!(invalid()));
        }
        let interval = &source.history.interval;
        hours(&interval.from, &interval.until)?;
        let captured = verified_range::<D>(original)?;
        let qualified = source.qualified();
        Ok(Some((Self { original, source, database }, NativeInterval { captured, qualified })))
    }

    pub fn original(&self) -> HistoryOriginal<'a, D> {
        self.original
    }

    pub fn index(self, population: Option<&NativeIdentity>) -> Result<QueryHistory<'a, D>> {
        let mut populations = PopulationIndex::new(self.source, population)?;
        let mut queries = BTreeMap::new();
        let mut plans = BTreeMap::new();
        let mut measurements = Measurements::default();
        for (position, row) in self.original.records().iter().enumerate() {
            let exported = row.row();
            let (key, wait_category) = match D::history_row(&exported.record).ok_or_else(|| locate_error!(invalid()))? {
                HistoryRow::Query(definition) => {
                    if queries.insert(definition.id.as_str(), (position, definition)).is_some() {
                        return Err(locate_error!(invalid()));
                    }
                    continue;
                }
                HistoryRow::Plan(definition) => {
                    if plans.insert(definition.id.as_str(), (position, definition)).is_some() {
                        return Err(locate_error!(invalid()));
                    }
                    continue;
                }
                HistoryRow::Runtime(row) => {
                    populations.runtime(exported, row)?;
                    (&row.key, None)
                }
                HistoryRow::Wait(row) => {
                    populations.wait(exported, row)?;
                    (&row.key, Some(row.category.as_str()))
                }
            };
            measurements.include(key, wait_category, exported.record_id.as_ref().map(|_| position))?;
        }
        Ok(QueryHistory { input: self, populations, queries, plans, measurements })
    }
}

pub struct QueryHistory<'a, D: HistoryDomain> {
    input: HistoryInput<'a, D>,
    populations: PopulationIndex<'a, <D as EvidenceDomain>::Row, D::Pages>,
    queries: BTreeMap<&'a str, (usize, &'a QueryDefinition)>,
    plans: BTreeMap<&'a str, (usize, &'a PlanDefinition)>,
    measurements: Measurements<'a>,
}

impl<'a, D: HistoryDomain> QueryHistory<'a, D> {
    pub fn original(&self) -> HistoryOriginal<'a, D> {
        self.input.original
    }
    pub fn source(&self) -> QuerySource<'a> {
        self.input.source
    }
    pub fn database(&self) -> &'a DatabaseIdentity {
        self.input.database
    }
    pub fn populations(&self) -> impl Iterator<Item = &NativeRows<'a, D::Row, D::Pages>> {
        self.populations.populations()
    }

    pub(in super::super) fn available_definitions(
        &self,
    ) -> impl Iterator<Item = (DefinitionKey<'a>, DefinitionBody<'a>)> {
        let queries = self
            .queries
            .values()
            .filter(|(_, definition)| definition.sql.is_available())
            .map(|&(_, definition)| (DefinitionKey::Query(&definition.id), DefinitionBody::Query(definition)));
        let plans = self
            .plans
            .values()
            .map(|&(_, definition)| definition)
            .filter(|definition| definition.plan.is_available())
            .map(|definition| (DefinitionKey::Plan(&definition.id), DefinitionBody::Plan(definition)));
        queries.chain(plans)
    }

    pub(in super::super) fn join(&self, references: &StatementReferences) -> Result<BoundDefinitions<'a>> {
        let query_id = references.query.as_ref().and_then(|reference| reference.definition_id.as_deref());
        let plan_id = references.plan.as_ref().and_then(|reference| reference.definition_id.as_deref());
        let query = query_id.and_then(|id| self.queries.get(id).map(|(_, definition)| *definition));
        let plan = plan_id.and_then(|id| self.plans.get(id).map(|(_, definition)| *definition));
        let source = self.original().source();
        let query = references.bind_query_definition(source, query).map_err(binding_error)?;
        let plan = references.bind_plan_definition(source, plan).map_err(binding_error)?;
        Ok(BoundDefinitions { query, plan: plan.map(Plan::from) })
    }

    /// The caller supplies a variant measured in this population. An unrelated cache
    /// entry or an unavailable body cannot supply a link to a plan.
    pub(in super::super) fn plan_reference<R>(
        &self,
        variant: &culprit_model::workload::PlanVariant<R>,
    ) -> Result<Option<DiagnosticEvidenceRef>> {
        let &(position, definition) = self.plans.get(variant.id.as_str()).ok_or_else(|| locate_error!(invalid()))?;
        if variant.native_identity.as_ref() != Some(&definition.identity) {
            return Err(locate_error!(invalid()));
        }
        definition.plan.is_available().then(|| self.original().reference(position)).transpose()
    }

    /// The statement that a row measured. Only that row says which query and plan it was. A selected definition may add the
    /// text, accompanied by its own receipt.
    pub fn measured_statement(&self, position: usize) -> Result<Option<DerivedParticipant>> {
        let runtime = self.runtime(position)?;
        let references = &runtime.key.references;
        let Some(query) = references.query_identity() else { return Ok(None) };
        let measured = self.original().reference(position)?;
        let mut evidence = vec![measured.clone()];
        let sql = match self.link(references)? {
            Some(definition) => {
                evidence.push(definition.reference);
                definition.sql
            }
            None => DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        };
        let plan = references.plan_identity();
        let plans = plan
            .map(|identity| DerivedHistoryPlan { identity, plan_hash: None, link: DerivedPlanLink::Historical })
            .into_iter()
            .collect();
        let statement = DerivedStatement {
            identity: Some(DerivedStatementIdentity::QueryHistory(query.clone())),
            history: Some(DerivedHistoryMatch::Exact { query, plans, evidence }),
            ..DerivedStatement::new(sql)
        };
        let ran = runtime.first_execution_at.as_deref().zip(runtime.last_execution_at.as_deref());
        let when = ran.and_then(|(first, last)| DerivedWhen::measured(first, last)).unwrap_or(DerivedWhen::Unknown);
        Ok(Some(DerivedParticipant::without_session(statement, when, None, measured)))
    }

    pub fn finding(
        &self,
        population: &CollectedQueryPopulation,
        collected: &[CollectedQueryInput],
        queries: &[QueryRef],
        statement: Option<&StatementFamily>,
    ) -> Result<FindingEvidence> {
        let ids = queries.iter().map(|query| query.id.as_str()).collect::<BTreeSet<_>>();
        let inputs = collected.iter().filter(|input| ids.contains(input.query_id.as_str())).collect::<Vec<_>>();
        let mut positions = BTreeSet::new();
        for input in &inputs {
            let first = QuerySource::representative(input)?;
            if self.source().group_key(first, population)? != input.query_id {
                return Err(locate_error!(invalid()));
            }
            for key in &input.measurements {
                self.measurements.positions(key, &mut positions)?;
            }
        }
        let mut plans = HashMap::<_, Option<f64>>::new();
        for &position in &positions {
            let runtime = self.runtime(position)?;
            let time = plans.entry(&runtime.key.references).or_insert(Some(0.0));
            *time = time.zip(runtime.total_time_ms()).map(|(plan, row)| plan + row);
        }
        // The costliest plans first, and those whose time isn't known last. No time is negative, so the bits compare
        // as the numbers do.
        let ranked = positions.into_iter().map(|position| {
            let time = plans[&self.runtime(position)?.key.references];
            Ok(((self.original().records()[position].row_ordinal(), position), Reverse(time.map(f64::to_bits))))
        });
        let ranked = ranked.collect::<Result<_>>()?;
        let links = FindingLinks::choose(ranked, |(_, position)| self.original().reference(position))?;
        let mut found = FindingEvidence::collect(
            queries,
            |_| match inputs.as_slice() {
                [input] => self.link(&input.references),
                _ => Ok(None),
            },
            links,
        )?;
        if let Some(statement) = statement {
            // The costliest of its queries whose text was read. If they are known to be one statement, all have the same.
            let definitions = inputs.iter().filter_map(|input| self.link(&input.references).transpose());
            let definitions = definitions.collect::<Result<Vec<_>>>()?;
            let of = |member: &FamilyMember| {
                let mut own = definitions.iter().filter(|definition| definition.identity == member.query);
                own.find(|definition| definition.sql.is_available())
            };
            found.text = statement.members.iter().find_map(of).cloned().or(found.text);
        }
        Ok(found)
    }

    fn runtime(&self, position: usize) -> Result<&'a RuntimeMeasurement<D::Pages>> {
        match self.original().records().get(position).map(|row| D::history_row(&row.row().record)) {
            Some(Some(HistoryRow::Runtime(runtime))) => Ok(runtime),
            _ => Err(locate_error!(invalid())),
        }
    }

    fn link(&self, references: &StatementReferences) -> Result<Option<DefinedQuery>> {
        let Some(query) = self.join(references)?.query else { return Ok(None) };
        let &(position, _) = self.queries.get(query.id.as_str()).ok_or_else(|| locate_error!(invalid()))?;
        Ok(Some(DefinedQuery {
            identity: query.identity.clone(),
            reference: self.original().reference(position)?,
            sql: query.sql.clone(),
        }))
    }
}

fn binding_error(cause: Error) -> Error {
    if cause.diagnostic().is_some() { invalid().with_diagnostic_from(&cause) } else { locate_error!(invalid()) }
}
