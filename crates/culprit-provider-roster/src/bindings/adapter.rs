//! The only boundary between typed drivers and the application provider interface.
//! A driver settles its native read before the projection can inspect the result.
use crate::{
    BuiltinSafety, CostQualification, Provider, ProviderConstructionPolicy, ProviderDeclaration, ProviderReadContext,
    QuerySession, ScanSource,
};
use culprit_core::{
    LiveState, SnapshotAcquisition,
    telemetry::{NativeSessionReadWork, RecipeDescriptor, RecipeSelector},
};
use culprit_model::{
    ComponentVersion, Engine, Result, ServerInfo,
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::BuiltinPlan;
use culprit_protocol::{SourceShutdown, connection::ConnectionSpec};
use culprit_provider_contract::{Connect, EngineProvider};

/// Answers involving the installed unions belong to the application. Each input is
/// statically the result type of this particular driver, including retained plan facts.
pub(crate) trait Projection: Connect<NativeSessionReadWork> + Sized {
    const SCAN_BUDGET: Self::ScanBudget;
    fn snapshot(input: Self::Acquisition, options: &SnapshotOptions) -> Result<SnapshotAcquisition>;
    fn plan(owner: Engine, input: Self::Plan) -> Result<BuiltinPlan>;
    fn sessions(owner: Engine, input: Self::Live) -> Result<LiveState>;
}

pub(crate) struct Adapter<E: EngineProvider>(pub E::Driver);

/// Lookup and construction share the same owner. Declaring a provider is pure.
/// Registration stores the constructor, never an open connection.
impl<E: Projection> Adapter<E> {
    pub(crate) fn bind(driver: E::Driver) -> Self {
        Self(driver)
    }
    pub(crate) fn declaration(
        recipes: Vec<RecipeDescriptor>,
        profile_selectors: Vec<RecipeSelector>,
        builtin_safety: Option<BuiltinSafety>,
        cost_qualification: Option<CostQualification>,
    ) -> ProviderDeclaration
    where
        Self: Provider,
    {
        ProviderDeclaration {
            engine: E::ID,
            reads: E::READS,
            construction: ProviderConstructionPolicy::DeferredNativeWork,
            open: |spec, owner, context| Ok(Box::new(Self::open(spec, owner, context)?)),
            recipes,
            profile_selectors,
            builtin_safety,
            cost_qualification,
        }
    }

    pub(crate) fn open(spec: &ConnectionSpec, owner: Engine, context: ProviderReadContext) -> Result<Self> {
        if owner.id() != E::ID {
            return Err(culprit_model::EngineRefusal::InvalidSource.into());
        }
        E::open(spec, owner, &context).map(Self::bind)
    }
}

#[async_trait::async_trait]
impl<E: Projection> ScanSource for Adapter<E> {
    fn engine(&self) -> Engine {
        E::engine(&self.0)
    }

    fn collector_version(&self) -> ComponentVersion {
        E::collector_version()
    }

    fn source_shutdown(&self) -> SourceShutdown {
        E::source_shutdown(&self.0)
    }

    async fn probe(&self) -> Result<ServerInfo> {
        E::probe(&self.0).await
    }

    async fn acquire(&self, connection: &str, options: &SnapshotOptions) -> Result<SnapshotAcquisition> {
        let input = E::acquire(&self.0, connection, options, E::SCAN_BUDGET).await?;
        E::snapshot(input, options)
    }
}

#[async_trait::async_trait]
impl<E: Projection> QuerySession for Adapter<E> {
    async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<BuiltinPlan> {
        let plan = E::explain(&self.0, sql, mode).await?;
        E::plan(E::engine(&self.0), plan)
    }

    async fn live(&self) -> Result<LiveState> {
        let live = E::live(&self.0).await?;
        E::sessions(E::engine(&self.0), live)
    }

    async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        E::run(&self.0, sql, limit).await
    }

    async fn preview(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        E::preview(&self.0, sql, limit).await
    }
}
