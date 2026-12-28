//! Open an observed SQL Server driver and keep its results in the owner's types.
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
    pub use culprit_mssql_provider::{
        ActivityApproval, AgentJobsRequest, BackupHistoryRequest, BlockingRequest, CacheEntryMemoryFocus, CacheRead,
        CacheRequest, CatalogRead, Census, CleanupRequest, CounterRead, DeadlockSelection, FrozenDeclaration,
        FrozenRequest, GrantRequest, HeldRequest, HistorySelection, HolderRequest, LocalPoint, LogicalCapture,
        LogicalRead, LogicalRequest, ManagedInstanceSelection, MissingIndexesRequest, MssqlChangeCaptureFamily,
        MssqlColumnstoreTarget, MssqlFullTextPopulationTarget, MssqlProvider, NativeExecutionFocus,
        NativeFailuresRequest, OperationalRequest, PoolSettingsRequest, ProcessorRead, QueryPlanPoint, ReaderWork,
        RecoveryRequest, ReplicationRequest, ResourceHistorySelection, SettingsRequest, StreamRequest, StreamedCapture,
        TableMemoryRequest, TaskSpaceRequest, WriterRequest, capture_budgets, capture_recipes, component_version,
        request_work, safety, sources,
    };
}

pub struct MssqlHost;

impl<Work> Connect<Work> for MssqlHost
where
    Work: NativeWork<Summary: Send> + 'static,
    culprit_protocol::read_metrics::ReadWorkMetrics<Work>:
        From<culprit_mssql::resources::session_read::qualification::SourceReadMetrics>,
{
    fn open(spec: &ConnectionSpec, owner: Engine, context: &ProviderReadContext<Work>) -> Result<Self::Driver> {
        let driver = native::MssqlProvider::new_in(spec, owner, observation::observe(context))?;
        context.complete_reader_coverage();
        Ok(driver)
    }
}

impl EngineProvider for MssqlHost {
    type Driver = native::MssqlProvider;
    type Acquisition = culprit_mssql::scan::MssqlAcquisition;
    type Plan = culprit_mssql_portable::plan::MssqlPlan;
    type Live = culprit_mssql::activity::live::LiveReading;
    type ScanBudget = ();

    const ID: EngineId = culprit_mssql::ID;
    const READS: DeclaredReads = native::capture_recipes::DECLARED_READS;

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
        driver.read_snapshot(connection, options)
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
