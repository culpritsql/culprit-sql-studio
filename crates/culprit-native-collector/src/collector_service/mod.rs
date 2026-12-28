//! Runtime composition owns credentials and adapters. Recovery precedes source admission and publication.

pub mod config;
mod destination;
#[cfg(any(test, feature = "test-support"))]
pub use destination::OpenSink;
pub use destination::{deployment_assets, installed_store_kinds};
mod file_feeds;
mod host;
mod monitoring;
mod observed;
mod recovery;
mod resources;
mod restore;
mod runtime;
mod sources;
mod synthesis;
pub use host::{EnrollableSource, SavedSource, SourceHost, SourceProvider, SourcePublication, SourceWorkers};
pub use runtime::CollectorRuntime;
#[cfg(test)]
mod startup_tests;
#[cfg(test)]
mod unusable_tests;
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
    delivery::{
        object_store::{NativeRecovery, ObjectRecoveryStore},
        recovery::unreachable,
        worker::DeliveryWorker,
    },
    diagnostics::DiagnosticPolicies,
    health::{CollectorHealth, HealthServer},
    lifecycle::with_background,
    native_capture::{DeclaredCaptures, publication_domain},
    outbox::Outbox,
    service::{ArchiveOutage, CollectorService, ServiceReporter, run_delivery},
    synthesis::AutomaticSynthesis,
};
use config::*;
use culprit_collector::ending::Ended;
use culprit_core::{evidence::NativeRange, telemetry::*};
use culprit_evidence::analytical::write_store::StoreWriteDestination;
use culprit_evidence::delivery::{contract::Contract, object_store::transport::ObjectTransport, sign_in::SignIn};
use culprit_model::{Error, Result, error_detail::DeliveryProblem};
use culprit_protocol::FleetSummary;
use observed::{ArchiveNotice, HealthSources, ObservedReporter};
use restore::{Journals, RecoveredOutbox, Restoration};
use sources::Sources;
use std::{path::Path, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

const ASK_ARCHIVE_AGAIN_AFTER: Duration = Duration::from_secs(5);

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
    /// The bucket or container of the archive, as an operator knows it.
    pub archive: String,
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
            // Somebody who checks the configuration wants every connection to work.
            if let Some(error) = sources::bind(&mut host, config, credentials.as_ref()).into_values().next() {
                return Err(error);
            }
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
        Ok(Self { host, credentials, recovery: transport, archive: recovery.access_scope, destination, contract })
    }
    pub async fn open(self, start: RecoveryStart) -> Result<OpenAdapters<H>> {
        let Self { host, credentials, recovery: transport, archive, destination, contract } = self;
        let policy = NativeRecovery::new(host.roster().clone());
        let recovery = Arc::new(match start {
            RecoveryStart::Initialize => ObjectRecoveryStore::create(policy, transport, contract.clone()).await?,
            RecoveryStart::Open => ObjectRecoveryStore::open(policy, transport, contract.clone()).await?,
        });
        Ok(Adapters { host, credentials, recovery, archive, destination, contract })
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
    // Explicit validate() still checks every configured source offline. A start sets the unusable ones aside.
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
    let probes = async {
        probes.run(cancellation).await;
        Ok(())
    };
    with_background(cancellation, run_configured(runtime, delivery, &run), probes).await
}

/// Everything that needs the archive before the first read.
struct Started<H> {
    recovery: Arc<ObjectRecoveryStore>,
    destination: Box<dyn StoreWriteDestination>,
    contract: Contract,
    roster: Arc<culprit_model::Roster>,
    automatic: AutomaticSynthesis,
    recovered: RecoveredOutbox,
    journals: Journals,
    sources: Sources<H>,
}

/// None when the run was cancelled meanwhile.
async fn start<H: SourceHost>(
    runtime: &CollectorRuntime<H>,
    delivery: ConfiguredAdapters<H>,
    run: &ServiceRun<'_>,
) -> Result<Option<Started<H>>> {
    let Adapters { host, credentials, recovery, destination, contract, .. } =
        delivery.open(RecoveryStart::Open).await?;
    if run.cancellation.is_cancelled() {
        return Ok(None);
    }
    let automatic = synthesis::configured(runtime, &host)?;
    let admission = Arc::new(DeclaredCaptures::new(host.roster().clone()));
    let Some((mut recovered, journals)) = restore::recover(run, admission, &recovery, &contract, &automatic).await?
    else {
        return Ok(None);
    };
    let roster = host.roster().clone();
    let sources = sources::activate(run, host, credentials.as_ref(), &recovery, &mut recovered).await;
    let sources = recovered.outbox.records().step(run.max_work.is_none(), sources).await?;
    Ok(sources.map(|sources| Started {
        recovery,
        destination,
        contract,
        roster,
        automatic,
        recovered,
        journals,
        sources,
    }))
}

/// Without the archive's lease another collector could be reading the same databases, so nothing is read until the
/// archive answers. A process that ended instead would come back later after every try. Each try starts over, because
/// only an archive that answered can say what this process already owns.
async fn start_when_archive_answers<H: SourceHost>(
    runtime: &CollectorRuntime<H>,
    delivery: ConfiguredAdapters<H>,
    run: &ServiceRun<'_>,
) -> Result<Option<Started<H>>> {
    let asked = tokio::time::Instant::now();
    let mut notice = ArchiveNotice::default();
    let mut delivery = Some(delivery);
    loop {
        let adapters = match delivery.take() {
            Some(first) => first,
            None => ConfiguredAdapters::new(run.config, SourceMode::DeliveryOnly, runtime)?,
        };
        let archive = adapters.archive.clone();
        match start(runtime, adapters, run).await {
            // Finite work reports its error instead of becoming a service.
            Err(error) if run.max_work.is_none() && unreachable(&error) => {
                let sign_in = (SignIn::of(&error) == Some(SignIn::Archive)).then(|| error.message.clone());
                run.observed.delivery(None, Err(error))?;
                notice.update(
                    &run.observed,
                    Some(ArchiveOutage { lasted: asked.elapsed(), awaited: Some(archive), sign_in }),
                )?;
            }
            started => {
                notice.update(&run.observed, None)?;
                return started;
            }
        }
        tokio::select! { biased;
            _ = run.cancellation.cancelled() => return Ok(None),
            _ = tokio::time::sleep(ASK_ARCHIVE_AGAIN_AFTER) => {}
        }
    }
}

async fn run_configured<H: SourceHost>(
    runtime: &CollectorRuntime<H>,
    delivery: ConfiguredAdapters<H>,
    run: &ServiceRun<'_>,
) -> Result<FleetSummary> {
    let Some(started) = Box::pin(start_when_archive_answers(runtime, delivery, run)).await? else {
        return Ok(FleetSummary::default());
    };
    let Started { recovery, destination, contract, roster, automatic, mut recovered, mut journals, sources } = started;
    let (records, is_service) = (recovered.outbox.records().clone(), run.max_work.is_none());
    let store = destination.store();
    let publication = destination::open(
        destination,
        contract,
        recovery.clone(),
        &run.config.state.join("scratch"),
        publication_domain(roster),
    );
    let publication = records.step(is_service, publication).await?;
    #[cfg(any(test, feature = "test-support"))]
    let publication = match &runtime.sink {
        Some(sink) => publication.delivering_to(sink)?,
        None => publication,
    };
    let (outbox, restoration) = (&mut recovered.outbox, &mut recovered.restoration);
    let backlogs = journals.backlogs();
    let delivery = publication.worker(outbox.delivery(), journals.writers(), recovered.fence);
    let delivery = records.step(is_service, delivery).await?;
    let readers = HealthSources::new(outbox.delivery(), recovery.clone(), backlogs, delivery.obstacles(), store);
    if is_service {
        records.runs().await?;
    }
    let health = run.observed.health;
    health.initialized()?;
    let background = with_background(
        run.cancellation,
        readers.refresh(&run.observed, &run.config.state, run.cancellation),
        synthesis::run(outbox.delivery(), &automatic, run.cancellation, health, &run.observed),
    );
    let work = run_workers(run, &sources, outbox, restoration, &recovery, delivery);
    let ended = with_background(run.cancellation, work, background).await;
    if is_service {
        // If even this can't be written down, the next start says that nobody knows.
        _ = records.ends(&ended).await;
    }
    let reported = readers.stopped(&run.observed, &run.config.state).await;
    let summary = ended.map_err(Error::from)?;
    reported?;
    Ok(summary)
}

async fn run_workers<H: SourceHost>(
    run: &ServiceRun<'_>,
    sources: &Sources<H>,
    outbox: &mut Outbox,
    restoration: &mut Restoration,
    recovery: &ObjectRecoveryStore,
    mut delivery: DeliveryWorker<'_, NativeRange>,
) -> Result<FleetSummary, Ended> {
    let fleet = sources.fleet(run).await.map_err(Ended::at_start)?;
    // A service reads while the archive gives the rest back. A fixed amount of work begins with all of it.
    if fleet.is_none() || run.max_work.is_some() && !restoration.is_finished() {
        let ended = run.cancellation.child_token();
        let policies = DiagnosticPolicies::from_inventory(&run.config.inventory, &run.config.shard);
        let policies = policies.map_err(Ended::at_start)?;
        let (has_fleet, max_work) = (fleet.is_some(), run.max_work);
        let pending = restore::finish_pending(outbox, restoration, &policies, recovery, has_fleet, max_work, &ended);
        with_background(&ended, pending, run_delivery(&mut delivery, &ended, &run.observed)).await?;
    }
    let Some(fleet) = fleet else { return Ok(FleetSummary::default()) };
    let returning = restore::bring_back(outbox.beside(), restoration, recovery, run.cancellation);
    let source = fleet.runner(outbox, recovery).map_err(Ended::at_start)?;
    let mut service = CollectorService::new(source, delivery);
    let service = service.run(run.cancellation, run.max_work, &run.observed);
    with_background(run.cancellation, service, returning).await
}
