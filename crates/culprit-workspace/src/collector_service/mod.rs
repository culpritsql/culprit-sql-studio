//! Runtime composition owns credentials and adapters. Recovery precedes source admission and publication.

pub mod config;
mod destination;
pub use destination::{deployment_assets, installed_store_kinds};
mod file_feeds;
mod monitoring;
mod observed;
mod recovery;
mod restore;
mod runtime;
mod sources;
mod synthesis;
pub use runtime::CollectorRuntime;
#[cfg(test)]
mod startup_tests;
#[cfg(all(test, feature = "store-adx", feature = "recovery-azure", feature = "auth-azure"))]
mod tests;

use crate::collector::{
    delivery::{object_store::ObjectRecoveryStore, worker::DeliveryWorker},
    health::{CollectorHealth, HealthServer},
    lifecycle::with_background,
    outbox::Outbox,
    service::{CollectorService, ServiceReporter, run_delivery},
};
use crate::{SourceProfileAdmission, Workspace};
use config::*;
use culprit_core::{evidence::NativeRange, telemetry::*};
use culprit_evidence::analytical::write_store::StoreWriteDestination;
use culprit_evidence::delivery::{contract::Contract, object_store::transport::ObjectTransport};
use culprit_model::{Result, error_detail::DeliveryProblem};
use culprit_protocol::FleetSummary;
use observed::{HealthSources, ObservedReporter};
use sources::Sources;
use std::{path::Path, sync::Arc};
use tokio_util::sync::CancellationToken;

/// Delivery-only recovery never opens a native connection or enables native capture allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceMode {
    Collect,
    DeliveryOnly,
}

type ConfiguredAdapters = Adapters<Arc<dyn ObjectTransport>>;
type OpenAdapters = Adapters<Arc<ObjectRecoveryStore>>;

struct Adapters<R> {
    workspace: Workspace,
    credentials: Arc<dyn culprit_auth::CredentialResolver>,
    recovery: R,
    destination: Box<dyn StoreWriteDestination>,
    contract: Contract,
}

enum RecoveryStart {
    Initialize,
    Open,
}

impl ConfiguredAdapters {
    fn new(config: &CollectorConfig, mode: SourceMode, runtime: &CollectorRuntime) -> Result<Self> {
        let credentials: Arc<dyn culprit_auth::CredentialResolver> = match &runtime.credentials {
            Some(credentials) => credentials.clone(),
            None => Arc::new(culprit_auth::ConfiguredCredentials::with_providers(
                &config.credentials,
                &crate::credentials::collector_profile_registry(),
            )?),
        };
        Self::configured(config, mode, credentials, runtime)
    }
    fn configured(
        config: &CollectorConfig,
        mode: SourceMode,
        credentials: Arc<dyn culprit_auth::CredentialResolver>,
        runtime: &CollectorRuntime,
    ) -> Result<Self> {
        config.validate()?;
        let mut workspace = runtime.workspace(&config.workspace);
        if mode == SourceMode::Collect {
            workspace = sources::bind(workspace, config, credentials.as_ref())?;
        }
        let recovery = runtime.recovery.configure(&config.recovery, credentials.as_ref())?;
        let transport = recovery.transport;
        let destination = destination::configure(&config.target, credentials.clone(), transport.clone())?;
        if destination.staging_scope().is_some_and(|scope| scope == recovery.access_scope) {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        let contract = Contract::new(
            config.pipeline.clone(),
            config.shard.clone(),
            destination.destination().into(),
            destination.schema_digest().into(),
        )?;
        Ok(Self { workspace, credentials, recovery: transport, destination, contract })
    }
    async fn open(self, start: RecoveryStart) -> Result<OpenAdapters> {
        let Self { workspace, credentials, recovery: transport, destination, contract } = self;
        let recovery = Arc::new(match start {
            RecoveryStart::Initialize => ObjectRecoveryStore::create(transport, contract.clone()).await?,
            RecoveryStart::Open => ObjectRecoveryStore::open(transport, contract.clone()).await?,
        });
        Ok(Adapters { workspace, credentials, recovery, destination, contract })
    }
}

struct ServiceRun<'a> {
    config: &'a CollectorConfig,
    cancellation: &'a CancellationToken,
    observed: ObservedReporter<'a>,
    mode: SourceMode,
    max_work: Option<u32>,
}

async fn run_with_runtime(
    runtime: &CollectorRuntime,
    config: &CollectorConfig,
    mode: SourceMode,
    cancellation: &CancellationToken,
    max_work: Option<u32>,
    reporter: &dyn ServiceReporter,
) -> Result<FleetSummary> {
    // Startup must inspect durable source debt and restore native evidence before resolving source profiles.
    // Explicit validate() still checks every configured source offline.
    let delivery = ConfiguredAdapters::new(config, SourceMode::DeliveryOnly, runtime)?;
    if mode == SourceMode::DeliveryOnly && max_work.is_some() {
        return Err(DeliveryProblem::InvalidContract.error());
    }
    let health = CollectorHealth::for_assignments(&config.inventory, &config.shard)?;
    if mode == SourceMode::DeliveryOnly {
        health.source_disabled()?;
    }
    let probes = HealthServer::bind(config.health_listen, health.clone()).await?;
    let observed = ObservedReporter { health: &health, delegate: reporter };
    let run = ServiceRun { config, cancellation, observed, mode, max_work };
    with_background(cancellation, run_configured(runtime, delivery, &run), probes.run(cancellation)).await
}

async fn run_configured(
    runtime: &CollectorRuntime,
    delivery: ConfiguredAdapters,
    run: &ServiceRun<'_>,
) -> Result<FleetSummary> {
    let Adapters { workspace, credentials, recovery, destination, contract } =
        delivery.open(RecoveryStart::Open).await?;
    if run.cancellation.is_cancelled() {
        return Ok(FleetSummary::default());
    }
    let automatic = synthesis::configured(runtime, &workspace)?;
    let Some((mut recovered, mut journals)) =
        restore::recover(run, workspace.capture_admission(), &recovery, &contract, &automatic).await?
    else {
        return Ok(FleetSummary::default());
    };
    let roster = workspace.shared_roster();
    let Some(sources) = sources::activate(run, workspace, credentials.as_ref(), &recovery, &mut recovered).await?
    else {
        return Ok(FleetSummary::default());
    };

    let publication = destination::open(
        destination,
        contract,
        recovery.clone(),
        &run.config.state.join("scratch"),
        super::native_capture::publication_domain(roster),
    )?;
    let outbox = &mut recovered.outbox;
    let readers = HealthSources::new(outbox.delivery(), &journals);
    let delivery = publication.worker(outbox.delivery(), journals.writers(), recovered.fence)?;
    if let Some(reason) = sources.pause_reason() {
        run.observed.health.source_paused()?;
        run.observed.delegate.source_paused(&reason)?;
    }
    let health = run.observed.health;
    health.initialized()?;
    let background = with_background(
        run.cancellation,
        readers.refresh(health, run.cancellation),
        synthesis::run(outbox.delivery(), &automatic, run.cancellation, health, &run.observed),
    );
    let work = run_workers(run, &sources, outbox, &recovery, delivery);
    with_background(run.cancellation, work, background).await
}

async fn run_workers(
    run: &ServiceRun<'_>,
    sources: &Sources,
    outbox: &mut Outbox,
    recovery: &ObjectRecoveryStore,
    mut delivery: DeliveryWorker<'_, NativeRange>,
) -> Result<FleetSummary> {
    if let Some(fleet) = sources.fleet(run).await? {
        let source = fleet.runner(outbox, recovery)?;
        return CollectorService::new(source, delivery).run(run.cancellation, run.max_work, &run.observed).await;
    }
    run_delivery(&mut delivery, run.cancellation, &run.observed).await?;
    if let Some(reason) = sources.pause_reason() {
        return Err(reason);
    }
    Ok(FleetSummary::default())
}
