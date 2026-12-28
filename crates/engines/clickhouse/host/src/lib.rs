//! Open an observed ClickHouse driver and keep its results in the owner's types.
mod observation;
#[cfg(feature = "test-support")]
pub use observation::observe;

use culprit_model::{
    ComponentVersion, Engine, EngineId, Result, ServerInfo,
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_protocol::{SourceShutdown, connection::ConnectionSpec, read_metrics::NativeWork, recipes::DeclaredReads};
use culprit_provider_contract::{Connect, EngineProvider};
use culprit_read::provider_observation::ProviderReadContext;
use std::future::Future;

/// Native inputs used by the projection and by this host. Test drivers stay with the provider.
pub mod native {
    pub use culprit_clickhouse_provider::{
        ActivityFocus, Capture, CaptureReader, CaptureSelection, CapturedFact, ClickHouseInvestigation,
        ClickHouseProvider, DECLARED_READS, EstimatedPlan, LiveProcessesRead, OperationalCapture, RecipeKind,
        SAFETY_POLICY_VERSION, component_version, declared_recipes, sources,
    };
}

pub struct ClickHouseHost;

impl<Work> Connect<Work> for ClickHouseHost
where
    Work: NativeWork<Summary: Send> + 'static,
{
    fn open(spec: &ConnectionSpec, owner: Engine, context: &ProviderReadContext<Work>) -> Result<Self::Driver> {
        let driver = native::ClickHouseProvider::new_in(spec, owner, observation::observe(context))?;
        context.complete_reader_coverage();
        Ok(driver)
    }
}

impl EngineProvider for ClickHouseHost {
    type Driver = native::ClickHouseProvider;
    type Acquisition = culprit_clickhouse_knowledge::evidence::ClickHouseAcquisition;
    type Plan = native::EstimatedPlan;
    type Live = native::LiveProcessesRead;
    type ScanBudget = ();

    const ID: EngineId = culprit_clickhouse_knowledge::ID;
    const READS: DeclaredReads = native::DECLARED_READS;

    fn collector_version() -> ComponentVersion {
        native::component_version()
    }
    fn engine(driver: &Self::Driver) -> Engine {
        driver.engine()
    }
    fn source_shutdown(driver: &Self::Driver) -> SourceShutdown {
        driver.source_shutdown()
    }
    fn probe(driver: &Self::Driver) -> impl Future<Output = Result<ServerInfo>> + Send {
        driver.probe()
    }
    fn acquire(
        driver: &Self::Driver,
        connection: &str,
        options: &SnapshotOptions,
        _: Self::ScanBudget,
    ) -> impl Future<Output = Result<Self::Acquisition>> + Send {
        driver.acquire(connection, options)
    }
    fn live(driver: &Self::Driver) -> impl Future<Output = Result<Self::Live>> + Send {
        driver.live()
    }
    fn explain(driver: &Self::Driver, sql: &str, mode: ExplainMode) -> impl Future<Output = Result<Self::Plan>> + Send {
        driver.explain(sql, mode)
    }
    fn run(driver: &Self::Driver, sql: &str, limit: usize) -> impl Future<Output = Result<ResultSet>> + Send {
        driver.run(sql, limit)
    }
    fn preview(driver: &Self::Driver, sql: &str, limit: usize) -> impl Future<Output = Result<ResultSet>> + Send {
        driver.preview(sql, limit)
    }
}
