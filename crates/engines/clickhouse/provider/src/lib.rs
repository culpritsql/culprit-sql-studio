//! Read-only ClickHouse HTTP source. Warehouse delivery belongs to the engine's selected store.
mod catalog;
mod client;
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub use client::{parsed_tls_mode, parsed_tls_uses_configured_ca, parsed_tls_verification};
mod collect;
mod execution;
mod identity;
mod live;
mod recorded_plans;
mod safety;
pub use safety::{telemetry_profile_selectors, verify_builtin_safety};
pub mod sources;
mod telemetry;
mod workload;
use async_trait::async_trait;
use culprit_clickhouse_knowledge::{
    evidence::{ClickHouseAcquisition, ClickHouseQueryResources},
    reads::{ComparedPeriods, LiveProcessesRead},
};
use culprit_clickhouse_portable::plan::ClickHousePlanFacts;
use culprit_core::{ConnectionSpec, ProviderReadContext, telemetry::*};
use culprit_model::{
    ComponentVersion, DatabaseIdentity, Environment, ResolvedEngine, Result, Roster, ServerInfo,
    interactive::{ExplainMode, ResultSet},
    limits,
    plan::PlanWire,
    snapshot_options::SnapshotOptions,
};
pub use execution::EstimatedPlan;
pub use telemetry::telemetry_recipes;

pub fn component_version() -> ComponentVersion {
    ComponentVersion::package(
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION"),
        option_env!("CULPRIT_BUILD_REVISION").or(option_env!("GITHUB_SHA")),
    )
}

fn native_roster() -> Roster {
    Roster::new([&culprit_clickhouse_portable::PROFILE], &[&culprit_clickhouse_portable::ID])
        .expect("one native profile has one engine id")
}

fn native_owner() -> ResolvedEngine {
    static OWNER: std::sync::OnceLock<ResolvedEngine> = std::sync::OnceLock::new();
    *OWNER.get_or_init(|| {
        native_roster().require(&culprit_clickhouse_portable::ID).expect("the native profile admits its own id")
    })
}

pub struct ClickHouseProvider {
    client: client::Client,
    host: String,
    port: u16,
    environment: Environment,
}
impl ClickHouseProvider {
    pub fn new(spec: &ConnectionSpec, context: ProviderReadContext) -> Result<Self> {
        let client = client::Client::new(spec, context)?;
        Ok(Self { host: spec.host.clone(), port: client.port(), client, environment: spec.environment })
    }
    /// The shared plan route supplies these examples from the admitted snapshot companion.
    pub async fn sampled_execution_plan_with_resources(
        &self,
        target: &DatabaseIdentity,
        query_id: &str,
        resources: &ClickHouseQueryResources,
    ) -> Result<Option<PlanWire<ClickHousePlanFacts>>> {
        recorded_plans::sample_examples(self, target, query_id, &resources.examples).await
    }

    fn require_settled(&self) -> Result<()> {
        match self.client.shutdown() {
            SourceShutdown::Quiescent => Ok(()),
            SourceShutdown::Unconfirmed => Err(CollectionStop::CancellationUnconfirmed.error()),
        }
    }
}
#[async_trait]
impl culprit_core::TelemetryProvider for ClickHouseProvider {
    fn telemetry_source_for_safety(
        &self,
        request: &CollectionRequest,
        profile: &SourceProfileAdmission,
    ) -> Result<Box<dyn TelemetrySource>> {
        if !profile.matches_request(request)
            || !telemetry_recipes().iter().any(|recipe| recipe.accepts(request) && profile.matches_recipe(recipe))
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        telemetry::source(self, request, Some(profile))
    }
    fn telemetry_source(&self, request: &CollectionRequest) -> Result<Box<dyn TelemetrySource>> {
        telemetry::source(self, request, None)
    }
    async fn telemetry_resources(&self, request: &ResourceDiscoveryRequest) -> Result<Vec<CollectionResource>> {
        request.budget.validate()?;
        if request.kind != SharedResourceKind::Node {
            return Err(culprit_core::Error::new(
                culprit_core::ErrorCode::Unsupported,
                culprit_core::t!("collection.unsupported"),
            ));
        }
        let client = self.client.with_budget(&request.budget, None)?;
        let owner = identity::read(&client).await?;
        let resources = vec![CollectionResource {
            identity: owner.node_identity().into(),
            observed_at: identity::instant(owner.clock()?),
            collections: vec![TelemetryCollection::Snapshot(SnapshotDataset::Operational)],
        }];
        request.validate_result(&resources)?;
        Ok(resources)
    }
}

impl ClickHouseProvider {
    pub fn engine(&self) -> ResolvedEngine {
        self.client.engine()
    }

    pub fn source_shutdown(&self) -> SourceShutdown {
        self.client.shutdown()
    }

    pub async fn probe(&self) -> Result<ServerInfo> {
        Ok(identity::server(&identity::read(&self.client).await?))
    }

    pub async fn acquire(&self, connection: &str, options: &SnapshotOptions) -> Result<ClickHouseAcquisition> {
        collect::acquire(self, connection, options).await
    }

    pub async fn period_stats(
        &self,
        baseline: &culprit_model::Period,
        recent: &culprit_model::Period,
        population: Option<&NativeIdentity>,
    ) -> Result<ComparedPeriods> {
        if population.is_some() {
            return Err(culprit_model::Error::new(
                culprit_model::ErrorCode::Unsupported,
                culprit_model::t!("model.workload.population_unavailable"),
            ));
        }
        workload::periods(&self.client, baseline, recent).await
    }

    pub async fn live(&self) -> Result<LiveProcessesRead> {
        live::read(&self.client).await
    }

    pub async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<EstimatedPlan> {
        execution::explain(&self.client, sql, mode).await
    }

    pub async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        execution::run(&self.client, sql, limit).await
    }

    pub async fn preview(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        execution::run(&self.client.with_timeout(limits::PREVIEW_TIMEOUT), sql, limit).await
    }
}

#[cfg(test)]
mod tests;
