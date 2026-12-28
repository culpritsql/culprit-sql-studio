//! Native operations at the driver boundary. The application chooses how to publish
//! each engine's answers. A host has no dependency on that choice or the installed engines.

use culprit_model::{
    ComponentVersion, Engine, EngineId, Result, ServerInfo,
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_protocol::{SourceShutdown, connection::ConnectionSpec, read_metrics::NativeWork, recipes::DeclaredReads};
use culprit_read::provider_observation::ProviderReadContext;
use std::future::Future;

/// A registration owns one driver and its native return types. Each operation borrows
/// that same driver through settlement. Dropping its future must preserve the state
/// that `source_shutdown` will observe. No trait object crosses this boundary.
pub trait EngineProvider: Send + Sync + 'static {
    type Driver: Send + Sync + 'static;
    type Acquisition: Send;
    type Plan: Send;
    type Live: Send;
    /// The published wire budget check a scan needs before accepting native rows.
    /// Hosts with no such callback use the unit type.
    type ScanBudget: Send;

    const ID: EngineId;
    const READS: DeclaredReads;

    fn collector_version() -> ComponentVersion;
    fn engine(driver: &Self::Driver) -> Engine;
    fn source_shutdown(driver: &Self::Driver) -> SourceShutdown;
    fn probe(driver: &Self::Driver) -> impl Future<Output = Result<ServerInfo>> + Send;
    fn acquire(
        driver: &Self::Driver,
        connection: &str,
        options: &SnapshotOptions,
        budget: Self::ScanBudget,
    ) -> impl Future<Output = Result<Self::Acquisition>> + Send;
    fn explain(driver: &Self::Driver, sql: &str, mode: ExplainMode) -> impl Future<Output = Result<Self::Plan>> + Send;
    fn live(driver: &Self::Driver) -> impl Future<Output = Result<Self::Live>> + Send;
    fn run(driver: &Self::Driver, sql: &str, limit: usize) -> impl Future<Output = Result<ResultSet>> + Send;
    fn preview(driver: &Self::Driver, sql: &str, limit: usize) -> impl Future<Output = Result<ResultSet>> + Send;
}

/// Attach the caller's observation before a native read can start. Only an engine
/// which measures session work needs a bound on how its counters enter the observation.
pub trait Connect<Work: NativeWork>: EngineProvider {
    fn open(spec: &ConnectionSpec, owner: Engine, context: &ProviderReadContext<Work>) -> Result<Self::Driver>;
}
