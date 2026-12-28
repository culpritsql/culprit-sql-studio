//! Open an observed MySQL driver and keep its results in the owner's types.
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
    pub use culprit_mysql_provider::{
        DECLARED_READS, LiveLockWait, LiveReply, MysqlNativeProfile, MysqlNativeSource, MysqlPlan, MysqlProvider,
        ScanEventWireValidation, compiled_read_signature, component_version, sources,
    };
}

pub struct MysqlHost;

impl<Work> Connect<Work> for MysqlHost
where
    Work: NativeWork<Summary: Send> + 'static,
{
    fn open(spec: &ConnectionSpec, owner: Engine, context: &ProviderReadContext<Work>) -> Result<Self::Driver> {
        let driver = native::MysqlProvider::new_in(spec, owner, observation::observe(context))?;
        context.complete_reader_coverage();
        Ok(driver)
    }
}

impl EngineProvider for MysqlHost {
    type Driver = native::MysqlProvider;
    type Acquisition = culprit_mysql_knowledge::scan::MysqlAcquisition;
    type Plan = native::MysqlPlan;
    type Live = native::LiveReply;
    type ScanBudget = native::ScanEventWireValidation;

    const ID: EngineId = culprit_mysql_knowledge::ID;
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
        budget: Self::ScanBudget,
    ) -> impl Future<Output = Result<Self::Acquisition>> + Send {
        driver.acquire(connection, options, budget)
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
