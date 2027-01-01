//! Multiple runtime populations share one owned native budget and immutable, incarnation-qualified definitions.
use super::*;
use crate::query_store::reads::definitions::{Definition, Kind};
use crate::query_store::reads::workload::Requesters;
use culprit_model::{NativePlanIdentity, NativeQueryIdentity};
use std::collections::{BTreeMap, HashMap};

mod datasets;
const MAX_BATCH_ROWS: usize = 100_000;

pub(super) struct Batch {
    budget: culprit_protocol::ReadBudget,
    definitions: BTreeMap<String, Definition>,
    askers: Option<Requesters>,
    waits: Option<Result<Vec<datasets::PlanWait>>>,
    interval: Option<Result<u32>>,
    totals: Option<Result<Vec<NativeRow>>>,
    per_query: Option<Result<Vec<NativeRow>>>,
    series_minutes: Option<u32>,
    trend_queries: Vec<String>,
    top_queries: usize,
}

impl Batch {
    fn new(top_queries: usize) -> Self {
        Self {
            budget: culprit_protocol::ReadBudget::new(MAX_BATCH_ROWS, CollectionBudget::default().total_bytes as usize),
            definitions: BTreeMap::new(),
            askers: None,
            waits: None,
            interval: None,
            totals: None,
            per_query: None,
            series_minutes: None,
            trend_queries: Vec::new(),
            top_queries,
        }
    }

    pub(super) fn charge(&mut self, rows: &[NativeRow]) -> Result<()> {
        for row in rows {
            self.budget.row_started()?;
            self.budget.charge_values(row.value_bytes())?;
        }
        Ok(())
    }
}

#[derive(serde::Serialize)]
#[serde(tag = "kind", content = "identity")]
enum ExpectedDefinition {
    Query(NativeQueryIdentity),
    Plan(NativePlanIdentity),
}

impl ExpectedDefinition {
    fn key(&self, limit: usize) -> Result<String> {
        serde_json::to_vec(&(self, limit)).map(|bytes| culprit_model::plan::digest(&bytes)).map_err(|_| invalid_data())
    }

    fn matches(&self, definition: &Definition) -> bool {
        match self {
            Self::Query(identity) => definition.query.as_ref() == Some(identity) && definition.plan.is_none(),
            Self::Plan(identity) => {
                definition.query.as_ref() == Some(&identity.query) && definition.plan.as_ref() == Some(identity)
            }
        }
    }
}

/// Only a complete, bounded discovery can issue this borrow of the original session.
/// Finishing consumes it, so a verified batch cannot select another group.
pub(crate) struct PopulationBatch<'a, R: SqlServerSession> {
    owner: &'a mut Reader<R>,
    catalog: RuntimePopulationCatalog,
}

impl<R: SqlServerSession> PopulationBatch<'_, R> {
    pub(crate) fn catalog(&self) -> &RuntimePopulationCatalog {
        &self.catalog
    }

    pub(crate) fn retirement_reason(&self) -> Option<&culprit_model::Error> {
        self.owner.retirement_reason()
    }

    pub(crate) async fn select(&mut self, population: Option<&NativeIdentity>) -> Result<&mut Reader<R>> {
        self.owner.select_group(population).await?;
        Ok(self.owner)
    }

    pub(crate) fn compilation_source(&mut self) -> &mut Reader<R> {
        self.owner
    }

    pub(crate) async fn finish(
        self,
    ) -> Result<(super::super::window_sql::FrozenWindow, super::super::window_sql::WindowVerification)> {
        self.owner.verify_batch().await
    }
}

/// A dropped discovery must not leave the reader able to query a replacement layout.
struct Discovery<'a, R: SqlServerSession> {
    owner: Option<&'a mut Reader<R>>,
}

impl<'a, R: SqlServerSession> Discovery<'a, R> {
    async fn prepare(mut self, minutes: u32) -> Result<PopulationBatch<'a, R>> {
        let reader = self.owner.as_deref_mut().ok_or_else(invalid_data)?;
        let result = reader.discover_membership(minutes).await;
        let owner = self.owner.take().ok_or_else(invalid_data)?;
        match result {
            Ok(catalog) => Ok(PopulationBatch { owner, catalog }),
            Err(error) => {
                owner.retire(&error);
                Err(error)
            }
        }
    }
}

impl<R: SqlServerSession> Drop for Discovery<'_, R> {
    fn drop(&mut self) {
        if let Some(reader) = self.owner.take() {
            reader.retire(&CollectionStop::Cancelled.error());
        }
    }
}

impl<R: SqlServerSession> Reader<R> {
    pub(crate) async fn begin_batch(&mut self, top_queries: usize, minutes: u32) -> Result<PopulationBatch<'_, R>> {
        self.admit()?;
        if self.batch.is_some() || self.profile.observed().is_some() {
            return Err(invalid_data());
        }
        self.batch = Some(Batch::new(top_queries));
        Discovery { owner: Some(self) }.prepare(minutes).await
    }

    async fn discover_membership(&mut self, minutes: u32) -> Result<RuntimePopulationCatalog> {
        let native = self.native_layout().await?;
        self.prepare_population_catalog(native).await?;
        if self.chooses_by_rows() {
            let read = self.load_summaries(minutes).await;
            // Listed groups are known without their rows too. Then each of them says that it couldn't be read.
            if self.membership.relies_on_summaries() || self.retirement_reason().is_some() {
                read?;
            }
        }
        self.membership.catalog().cloned().ok_or_else(invalid_data)
    }

    /// A new logical population does not reset the native session, deadline, row/byte limits or definition cache.
    async fn select_group(&mut self, population: Option<&NativeIdentity>) -> Result<()> {
        self.admit()?;
        if self.batch.is_none() {
            return Err(invalid_data());
        }
        if let Some(population) = population {
            super::super::replicas::requested_group(population)?;
        }
        match self.membership.original() {
            Some(catalog) => {
                catalog.select(population)?;
            }
            None if population.is_some() => {
                if self.membership.relies_on_summaries() {
                    let catalog = self.membership.catalog().ok_or_else(invalid_data)?;
                    if !population.is_some_and(|population| catalog.contains(population)) {
                        return Err(culprit_model::Error::new(
                            culprit_model::ErrorCode::Unsupported,
                            culprit_model::t!("provider.mssql.query_store.population_missing"),
                        ));
                    }
                } else {
                    return Err(culprit_model::Error::new(
                        culprit_model::ErrorCode::Unsupported,
                        culprit_model::t!("provider.mssql.query_store.population_missing"),
                    ));
                }
            }
            None => (),
        }
        self.requested_population = population.cloned();
        self.layout = None;
        self.runtime_layout().await?;
        Ok(())
    }

    pub(in crate::query_store::reads) async fn missing_index_askers(&mut self) -> Result<Requesters> {
        self.admit()?;
        if let Some(cached) = self.batch.as_ref().and_then(|batch| batch.askers.as_ref()) {
            return Ok(cached.clone());
        }
        let parameters = crate::sql_parameter::limit_parameter(Requesters::READ_LIMIT)?;
        let result =
            self.read(super::super::catalog_sql::MISSING_INDEX_ASKERS_SQL, parameters, Requesters::READ_LIMIT).await;
        if let Some(error) = self.retirement_reason() {
            return Err(error.clone());
        }
        let askers = Requesters::decode(result)?;
        if let Some(batch) = &mut self.batch {
            batch.askers = Some(askers.clone());
        }
        Ok(askers)
    }

    pub async fn query_definitions(
        &mut self,
        ids: &[String],
        identities: &HashMap<String, NativeQueryIdentity>,
        limit: usize,
    ) -> Result<Vec<Definition>> {
        let expected = ids
            .iter()
            .map(|id| {
                let identity = identities.get(id).filter(|identity| identity.is_valid()).ok_or_else(invalid_data)?;
                Ok((id.clone(), ExpectedDefinition::Query(identity.clone())))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        self.qualified_definitions(expected, Kind::Query, limit).await
    }

    pub async fn plan_definitions(
        &mut self,
        ids: &[String],
        identities: &HashMap<String, NativePlanIdentity>,
        limit: usize,
    ) -> Result<Vec<Definition>> {
        let expected = ids
            .iter()
            .map(|id| {
                let identity = identities.get(id).filter(|identity| identity.is_valid()).ok_or_else(invalid_data)?;
                Ok((id.clone(), ExpectedDefinition::Plan(identity.clone())))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        self.qualified_definitions(expected, Kind::Plan, limit).await
    }

    async fn qualified_definitions(
        &mut self,
        expected: BTreeMap<String, ExpectedDefinition>,
        kind: Kind,
        limit: usize,
    ) -> Result<Vec<Definition>> {
        self.admit()?;
        let mut found = BTreeMap::new();
        let mut missing = Vec::new();
        for (id, identity) in &expected {
            let key = identity.key(limit)?;
            match self.batch.as_ref().and_then(|batch| batch.definitions.get(&key)) {
                Some(definition) if identity.matches(definition) => {
                    found.insert(id.clone(), definition.clone());
                }
                Some(_) => return Err(self.source_changed()),
                None => missing.push(id.clone()),
            }
        }
        let definitions = self.definitions(&missing, kind, limit).await?;
        if definitions.len() != missing.len() {
            return Err(self.source_changed());
        }
        for definition in definitions {
            let Some(identity) = expected.get(&definition.id).filter(|identity| identity.matches(&definition)) else {
                return Err(self.source_changed());
            };
            if let Some(batch) = &mut self.batch {
                batch.definitions.insert(identity.key(limit)?, definition.clone());
            }
            found.insert(definition.id.clone(), definition);
        }
        Ok(found.into_values().collect())
    }
}

#[cfg(any(test, feature = "native-test-support"))]
impl<R: SqlServerSession> Reader<R> {
    // Driver qualification deliberately exercises individual phases, including rejected transitions.
    pub async fn prepare_population_batch(
        &mut self,
        top_queries: usize,
        minutes: u32,
    ) -> Result<RuntimePopulationCatalog> {
        self.begin_batch(top_queries, minutes).await.map(|batch| batch.catalog)
    }
    pub async fn select_batch_population(&mut self, population: Option<&NativeIdentity>) -> Result<()> {
        self.select_group(population).await
    }
    pub async fn finish_population_batch(
        &mut self,
    ) -> Result<(super::super::window_sql::FrozenWindow, super::super::window_sql::WindowVerification)> {
        self.verify_batch().await
    }
    pub fn limit_fixture_batch_bytes(&mut self, max_bytes: usize) {
        self.batch.as_mut().expect("active fixture batch").budget =
            culprit_protocol::ReadBudget::new(MAX_BATCH_ROWS, max_bytes);
    }
}
