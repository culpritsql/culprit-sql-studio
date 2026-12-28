//! The test engine returns portable scan fields and one native sample.
use culprit_model::{
    Ability, ComponentVersion, Coverage, Engine, EngineId, Result, ServerInfo, UtcInstant,
    interactive::{ExplainMode, ResultSet},
    snapshot::{Environment, SnapshotBase, SnapshotBaseFields},
    snapshot_options::SnapshotOptions,
};
use culprit_protocol::{SourceShutdown, connection::ConnectionSpec, read_metrics::NativeWork, recipes::DeclaredReads};
use culprit_provider_contract::{Connect, EngineProvider};
use culprit_read::provider_observation::ProviderReadContext;
use culprit_seventh_provider::{DECLARED_READS, ID, SeventhFact, read_cache_file};
use std::convert::Infallible;

pub struct SeventhHost;

impl<Work: NativeWork> Connect<Work> for SeventhHost {
    fn open(spec: &ConnectionSpec, owner: Engine, context: &ProviderReadContext<Work>) -> Result<Engine> {
        if spec.ssh.is_some() || spec.transport.is_some() {
            return Err(culprit_model::EngineRefusal::InvalidSource.into());
        }
        context.complete_reader_coverage();
        Ok(owner)
    }
}

impl EngineProvider for SeventhHost {
    type Driver = Engine;
    type Acquisition = (SnapshotBase, SeventhFact);
    type Plan = Infallible;
    type Live = Infallible;
    type ScanBudget = ();

    const ID: EngineId = ID;
    const READS: DeclaredReads = DECLARED_READS;

    fn collector_version() -> ComponentVersion {
        ComponentVersion::package(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"), None)
    }

    fn engine(driver: &Engine) -> Engine {
        *driver
    }

    fn source_shutdown(_: &Engine) -> SourceShutdown {
        SourceShutdown::Quiescent
    }

    async fn probe(_: &Engine) -> Result<ServerInfo> {
        Ok(ServerInfo {
            engine: ID,
            product: "Seventh".into(),
            version: "1.0".into(),
            edition: None,
            cloud: None,
            platform: None,
            database: "trial".into(),
            database_size_bytes: None,
            started_at: None,
            read_only_session: true,
            capabilities: Vec::new(),
            missing: Vec::new(),
        })
    }

    async fn acquire(driver: &Engine, connection: &str, _: &SnapshotOptions, (): ()) -> Result<Self::Acquisition> {
        let taken_at = UtcInstant::parse("2026-03-19T13:00:00Z")?;
        let base = SnapshotBase::assemble(
            SnapshotBaseFields {
                id: "seventh-scan".into(),
                connection: connection.into(),
                environment: Environment::Local,
                taken_at,
                duration_ms: 0.0,
                server: Self::probe(driver).await?,
                identity: None,
                runtime_populations: None,
                workload: None,
                query_families: Vec::new(),
                tables: Vec::new(),
                indexes: Vec::new(),
                columns: Vec::new(),
                foreign_keys: Vec::new(),
                missing_indexes: Vec::new(),
                statistics: Vec::new(),
                constraints: Vec::new(),
                histograms: None,
                settings: Vec::new(),
                waits: Vec::new(),
                resources: Vec::new(),
                pressure: None,
                deadlocks: None,
                evictions_before: None,
                sizes_before: None,
                scan_request: None,
                notes: Vec::new(),
                sources: Vec::new(),
                closed: Vec::new(),
            },
            Coverage::default(),
        )?;
        Ok((base, read_cache_file()))
    }

    async fn explain(driver: &Engine, _: &str, _: ExplainMode) -> Result<Infallible> {
        Err(driver.refused(Ability::PlanEstimates))
    }

    async fn live(driver: &Engine) -> Result<Infallible> {
        Err(driver.refused(Ability::Sessions))
    }

    async fn run(driver: &Engine, _: &str, _: usize) -> Result<ResultSet> {
        Err(driver.refused(Ability::Writes))
    }

    async fn preview(driver: &Engine, sql: &str, limit: usize) -> Result<ResultSet> {
        Self::run(driver, sql, limit).await
    }
}
