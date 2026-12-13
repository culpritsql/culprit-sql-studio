//! Read-only ClickHouse HTTP source. Warehouse delivery belongs to the engine's selected store.
mod client;
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub use client::{parsed_tls_mode, parsed_tls_uses_configured_ca, parsed_tls_verification};
mod execution;
mod safety;
pub use safety::{DeclaredRecipe, RecipeKind, SAFETY_POLICY_VERSION, declared_recipes};
pub mod sources;
pub use culprit_clickhouse_knowledge::evidence::{
    CURRENT_REQUEST_WORK, CapturedFact, ClickHouseInvestigation, CurrentRequestBinding, CurrentRequestWork,
};
use culprit_clickhouse_knowledge::{
    evidence::{ClickHouseAcquisition, ClickHouseQueryResources},
    reads::{self, ComparedPeriods, Identity, LiveProcesses, LiveProcessesRead, Session, WorkloadLog},
};
use culprit_clickhouse_portable::plan::ClickHousePlanFacts;
use culprit_model::{
    ComponentVersion, DatabaseIdentity, Environment, NativeIdentity, ResolvedEngine, Result, ServerInfo,
    SharedResourceIdentity,
    interactive::{ExplainMode, ResultSet},
    limits,
    plan::PlanWire,
    snapshot_options::SnapshotOptions,
};
use culprit_protocol::{CollectionBudget, SourceShutdown, connection::ConnectionSpec};
use culprit_read::{ReadApproval, StatementObserver};
pub use execution::EstimatedPlan;
use std::sync::Arc;
pub type CaptureReader = reads::CaptureReader<client::Client>;
pub use culprit_clickhouse_knowledge::reads::{
    ActivityFocus, ActivityFrame, ActivitySamples, Capture, CaptureSelection, FocusedSample, OperationalCapture,
};

pub fn component_version() -> ComponentVersion {
    ComponentVersion::package(
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION"),
        option_env!("CULPRIT_BUILD_REVISION").or(option_env!("GITHUB_SHA")),
    )
}

#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
fn test_owner() -> ResolvedEngine {
    let owner = &culprit_clickhouse_portable::ID;
    culprit_model::Roster::new([&culprit_clickhouse_portable::PROFILE], &[owner])
        .expect("one native profile has one engine id")
        .require(owner)
        .expect("the native profile admits its own id")
}

pub struct ClickHouseProvider {
    client: client::Client,
    host: String,
    port: u16,
    environment: Environment,
}
impl ClickHouseProvider {
    pub fn new(
        spec: &ConnectionSpec,
        engine: ResolvedEngine,
        observer: Option<Arc<dyn StatementObserver>>,
    ) -> Result<Self> {
        let client = client::Client::new(spec, engine, observer)?;
        Ok(Self { host: spec.host.clone(), port: client.port(), client, environment: spec.environment })
    }
    /// The shared plan route supplies these examples from the admitted snapshot companion.
    pub async fn sampled_execution_plan_with_resources(
        &self,
        target: &DatabaseIdentity,
        query_id: &str,
        resources: &ClickHouseQueryResources,
    ) -> Result<Option<PlanWire<ClickHousePlanFacts>>> {
        reads::sample_examples(&self.client, &self.host, self.port, target, query_id, &resources.examples).await
    }

    pub fn capture_reader(
        &self,
        selection: CaptureSelection,
        budget: &CollectionBudget,
        approval: Option<ReadApproval>,
    ) -> Result<CaptureReader> {
        CaptureReader::new(
            || self.client.with_budget(budget, approval),
            self.host.clone(),
            self.port,
            selection,
            budget,
        )
    }

    pub async fn discover_node(&self, budget: &CollectionBudget) -> Result<(SharedResourceIdentity, String)> {
        Identity::observed_node(&self.client.with_budget(budget, None)?).await
    }

    pub fn engine(&self) -> ResolvedEngine {
        self.client.engine()
    }

    pub fn source_shutdown(&self) -> SourceShutdown {
        self.client.shutdown()
    }

    pub async fn probe(&self) -> Result<ServerInfo> {
        Ok(Identity::read(&self.client).await?.server())
    }

    pub async fn acquire(&self, connection: &str, options: &SnapshotOptions) -> Result<ClickHouseAcquisition> {
        reads::acquire(&self.client.session()?, &self.host, self.port, self.environment, connection, options).await
    }

    pub async fn period_stats(
        &self,
        baseline: &culprit_model::Period,
        recent: &culprit_model::Period,
        population: Option<&NativeIdentity>,
    ) -> Result<ComparedPeriods> {
        WorkloadLog::periods(&self.client.session()?, baseline, recent, population).await
    }

    pub async fn live(&self) -> Result<LiveProcessesRead> {
        LiveProcesses::read(&self.client.session()?).await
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
