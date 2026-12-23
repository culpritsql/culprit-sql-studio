//! Runtime composition owns credentials and adapters. Recovery precedes source admission and publication.

pub mod config;
mod destination;
pub use destination::{deployment_assets, installed_store_kinds};
mod file_feeds;
mod host;
mod monitoring;
mod observed;
mod recovery;
mod restore;
mod runtime;
mod sources;
mod synthesis;
pub use host::{EnrollableSource, SavedSource, SourceHost, SourceProvider, SourcePublication, SourceWorkers};
pub use runtime::CollectorRuntime;
#[cfg(test)]
mod startup_tests;
/// Parts of the service that a host's own tests run against its real sources.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support {
    pub use super::{
        Adapters, ConfiguredAdapters, OpenAdapters, RecoveryStart, ServiceRun,
        destination::delivery_policy,
        file_feeds::fixture as file_feed,
        monitoring::{EnrolledBackend, Enrollment},
        observed::ObservedReporter,
        restore::{Journals, RecoveredOutbox, recover},
        sources::enable_collection,
        synthesis::{ANALYSIS_BUDGET, configured, install},
    };
}

use crate::collector::{
    delivery::{object_store::ObjectRecoveryStore, worker::DeliveryWorker},
    health::{CollectorHealth, HealthServer},
    lifecycle::with_background,
    native_capture::{DeclaredCaptures, publication_domain},
    outbox::Outbox,
    service::{CollectorService, ServiceReporter, run_delivery},
};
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

pub type ConfiguredAdapters<H> = Adapters<H, Arc<dyn ObjectTransport>>;
pub type OpenAdapters<H> = Adapters<H, Arc<ObjectRecoveryStore>>;

pub struct Adapters<H, R> {
    pub host: H,
    credentials: Arc<dyn culprit_auth::CredentialResolver>,
    pub recovery: R,
    pub destination: Box<dyn StoreWriteDestination>,
    pub contract: Contract,
}

pub enum RecoveryStart {
    Initialize,
    Open,
}

impl<H: SourceHost> ConfiguredAdapters<H> {
    pub fn new(config: &CollectorConfig, mode: SourceMode, runtime: &CollectorRuntime<H>) -> Result<Self> {
        let credentials: Arc<dyn culprit_auth::CredentialResolver> = match &runtime.credentials {
            Some(credentials) => credentials.clone(),
            None => Arc::new(culprit_auth::ConfiguredCredentials::with_providers(
                &config.credentials,
                &H::credential_profiles(),
            )?),
        };
        Self::configured(config, mode, credentials, runtime)
    }
    fn configured(
        config: &CollectorConfig,
        mode: SourceMode,
        credentials: Arc<dyn culprit_auth::CredentialResolver>,
        runtime: &CollectorRuntime<H>,
    ) -> Result<Self> {
        config.validate()?;
        let mut host = runtime.host(&config.workspace);
        if mode == SourceMode::Collect {
            host = sources::bind(host, config, credentials.as_ref())?;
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
        Ok(Self { host, credentials, recovery: transport, destination, contract })
    }
    pub async fn open(self, start: RecoveryStart) -> Result<OpenAdapters<H>> {
        let Self { host, credentials, recovery: transport, destination, contract } = self;
        let recovery = Arc::new(match start {
            RecoveryStart::Initialize => ObjectRecoveryStore::create(transport, contract.clone()).await?,
            RecoveryStart::Open => ObjectRecoveryStore::open(transport, contract.clone()).await?,
        });
        Ok(Adapters { host, credentials, recovery, destination, contract })
    }
}

pub struct ServiceRun<'a> {
    pub config: &'a CollectorConfig,
    pub cancellation: &'a CancellationToken,
    pub observed: ObservedReporter<'a>,
    pub mode: SourceMode,
    pub max_work: Option<u32>,
}

async fn run_with_runtime<H: SourceHost>(
    runtime: &CollectorRuntime<H>,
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

async fn run_configured<H: SourceHost>(
    runtime: &CollectorRuntime<H>,
    delivery: ConfiguredAdapters<H>,
    run: &ServiceRun<'_>,
) -> Result<FleetSummary> {
    let Adapters { host, credentials, recovery, destination, contract } = delivery.open(RecoveryStart::Open).await?;
    if run.cancellation.is_cancelled() {
        return Ok(FleetSummary::default());
    }
    let automatic = synthesis::configured(runtime, &host)?;
    let admission = Arc::new(DeclaredCaptures::new(host.roster().clone()));
    let Some((mut recovered, mut journals)) =
        restore::recover(run, admission, &recovery, &contract, &automatic).await?
    else {
        return Ok(FleetSummary::default());
    };
    let roster = host.roster().clone();
    let Some(sources) = sources::activate(run, host, credentials.as_ref(), &recovery, &mut recovered).await? else {
        return Ok(FleetSummary::default());
    };

    let publication = destination::open(
        destination,
        contract,
        recovery.clone(),
        &run.config.state.join("scratch"),
        publication_domain(roster),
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
        readers.refresh(&run.observed, run.cancellation),
        synthesis::run(outbox.delivery(), &automatic, run.cancellation, health, &run.observed),
    );
    let work = run_workers(run, &sources, outbox, &recovery, delivery);
    with_background(run.cancellation, work, background).await
}

async fn run_workers<H: SourceHost>(
    run: &ServiceRun<'_>,
    sources: &Sources<H>,
    outbox: &mut Outbox,
    recovery: &ObjectRecoveryStore,
    mut delivery: DeliveryWorker<'_, NativeRange>,
) -> Result<FleetSummary> {
    if let Some(fleet) = sources.fleet(run).await? {
        let source = fleet.runner(outbox, recovery)?;
        return CollectorService::new(source, delivery).run(run.cancellation, run.max_work, &run.observed).await;
    }
    let diagnoses = restore::finish_pending(outbox, run.config, recovery, run.cancellation);
    with_background(run.cancellation, run_delivery(&mut delivery, run.cancellation, &run.observed), diagnoses).await?;
    if let Some(reason) = sources.pause_reason() {
        return Err(reason);
    }
    Ok(FleetSummary::default())
}
