//! Runtime composition owns credentials and adapters; capture, recovery and delivery retain their own lifecycles.

use culprit_core::evidence::NativeRange;
use culprit_evidence::delivery::recovery::RecoveryRead as _;
use culprit_model::error_detail::{CollectionStop, DeliveryProblem};
use culprit_protocol::{
    DeliveryEntry, FleetCollectionEvent, FleetSummary, MAX_CURSOR_BYTES, MonitoringEnrollmentSummary,
    collector_fleet::MAX_FLEET_TARGETS,
};
pub mod config;
mod destination;
pub use destination::{deployment_assets, installed_store_kinds};
mod file_feeds;
mod monitoring;
mod recovery;
mod runtime;
mod synthesis;
pub use runtime::CollectorRuntime;
#[cfg(test)]
mod startup_tests;
#[cfg(all(test, feature = "store-adx", feature = "recovery-azure", feature = "auth-azure"))]
mod tests;
use crate::Workspace;
use crate::collector::delivery::journal::DeliveryHealthReader;
use crate::collector::delivery::journal::DeliveryJournal;
use crate::collector::delivery::object_store::ObjectRecoveryStore;
use crate::collector::delivery::recovery::RecoveryStore;
use crate::collector::delivery::restore::restore_diagnostic_inputs_page;
use crate::collector::delivery::restore::restore_diagnostics_page;
use crate::collector::delivery::worker::DeliveryJournals;
use crate::collector::delivery::worker::DeliveryWorker;
use crate::collector::diagnostics::DiagnosticPolicies;
use crate::collector::diagnostics::drain_pending as drain_diagnostics;
use crate::collector::fleet::FleetRunner;
use crate::collector::fleet::{FleetBackend, FleetJournal};
use crate::collector::health::CollectorHealth;
use crate::collector::health::HealthServer;
use crate::collector::lifecycle::with_background;
use crate::collector::outbox::Outbox;
use crate::collector::service::CollectorService;
use crate::collector::service::ServiceReporter;
use crate::collector::service::run_delivery;
use config::*;
use culprit_core::telemetry::*;
use culprit_evidence::analytical::write_store::StoreWriteDestination;
use culprit_evidence::delivery::contract::Contract;
use culprit_model::error::Result;
use culprit_read::cancellation::CollectionCancellation;
use std::{collections::BTreeSet, path::Path, sync::Arc};

/// Delivery-only recovery never opens a native connection or enables native capture allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceMode {
    Collect,
    DeliveryOnly,
}

struct Adapters {
    workspace: Workspace,
    credentials: Arc<dyn culprit_auth::CredentialResolver>,
    recovery: Arc<ObjectRecoveryStore>,
    destination: Box<dyn StoreWriteDestination>,
    contract: Contract,
}
struct ConfiguredAdapters {
    workspace: Workspace,
    credentials: Arc<dyn culprit_auth::CredentialResolver>,
    recovery: Arc<dyn culprit_evidence::delivery::object_store::transport::ObjectTransport>,
    destination: Box<dyn StoreWriteDestination>,
    contract: Contract,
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
            workspace = bind_sources(workspace, config, credentials.as_ref())?;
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
}
impl Adapters {
    async fn open(
        config: &CollectorConfig,
        initialize: bool,
        mode: SourceMode,
        runtime: &CollectorRuntime,
    ) -> Result<Self> {
        let ConfiguredAdapters { workspace, credentials, recovery: transport, destination, contract } =
            ConfiguredAdapters::new(config, mode, runtime)?;
        let recovery = Arc::new(if initialize {
            ObjectRecoveryStore::create(transport, contract.clone()).await?
        } else {
            ObjectRecoveryStore::open(transport, contract.clone()).await?
        });
        Ok(Self { workspace, credentials, recovery, destination, contract })
    }
    fn activate_sources(mut self, config: &CollectorConfig) -> Result<Self> {
        self.workspace = bind_sources(self.workspace, config, self.credentials.as_ref())?;
        Ok(self)
    }
}

fn bind_sources(
    mut workspace: Workspace,
    config: &CollectorConfig,
    credentials: &dyn culprit_auth::CredentialResolver,
) -> Result<Workspace> {
    let routes: BTreeSet<_> = config
        .inventory
        .targets
        .iter()
        .filter(|target| target.shard == config.shard)
        .map(|target| target.connection.as_str())
        .collect();
    for connection in routes {
        if file_feeds::file_only_route(config, connection) {
            workspace.validate_target_route(connection)?;
            continue;
        }
        let stored = workspace.validate_target_route(connection)?;
        if stored.auth.uses_token_provider()
            && let Some(profile) = config.source_credentials.get(connection)
        {
            workspace = workspace.with_connection_tokens(connection, credentials.database(profile)?)?;
        }
        workspace.validate_target(connection)?;
    }
    Ok(workspace)
}

async fn run_with_runtime(
    runtime: &CollectorRuntime,
    config: &CollectorConfig,
    mode: SourceMode,
    cancellation: &CollectionCancellation,
    max_work: Option<u32>,
    reporter: &dyn ServiceReporter,
) -> Result<FleetSummary> {
    // Startup must inspect durable source debt and restore native evidence before resolving source profiles.
    // Explicit validate() still checks every configured source offline.
    ConfiguredAdapters::new(config, SourceMode::DeliveryOnly, runtime)?;
    if mode == SourceMode::DeliveryOnly && max_work.is_some() {
        return Err(DeliveryProblem::InvalidContract.error());
    }
    let health = CollectorHealth::for_assignments(&config.inventory, &config.shard)?;
    if mode == SourceMode::DeliveryOnly {
        health.source_disabled()?;
    }
    let probes = HealthServer::bind(config.health_listen, health.clone()).await?;
    with_background(
        cancellation,
        run_configured(runtime, config, mode, cancellation, max_work, reporter, &health),
        probes.run(cancellation),
    )
    .await
}
async fn run_configured(
    runtime: &CollectorRuntime,
    config: &CollectorConfig,
    mode: SourceMode,
    cancellation: &CollectionCancellation,
    max_work: Option<u32>,
    reporter: &dyn ServiceReporter,
    health: &CollectorHealth,
) -> Result<FleetSummary> {
    let mut adapters = Adapters::open(config, false, SourceMode::DeliveryOnly, runtime).await?;
    if cancellation.is_cancelled() {
        return Ok(FleetSummary::default());
    }
    private_state(&config.state)?;
    let outbox_path = config.state.join("outbox");
    let mut outbox = if outbox_path.try_exists().map_err(|_| storage())? {
        Outbox::open(adapters.workspace.capture_admission(), &outbox_path)?
    } else {
        Outbox::create_remote(
            adapters.workspace.capture_admission(),
            &outbox_path,
            config.limits.clone(),
            adapters.recovery.id(),
        )?
    };
    let recovered = crate::collector::service::recover_outbox(&mut outbox, reporter).await?;
    if outbox.status(1, None).await?.limits != config.limits {
        return Err(DeliveryProblem::InvalidContract.error());
    }
    let automatic = synthesis::configured(runtime, &adapters.workspace)?;
    synthesis::install(&mut outbox, &automatic, cancellation).await?;
    if cancellation.is_cancelled() {
        return Ok(FleetSummary::default());
    }
    health.synthesis_registered()?;
    // Outbox recovery still owns its native epoch. Each selected route checks its own independent journal.
    let source_paused = mode == SourceMode::Collect && recovered.source_debts > 0;
    let mut journal = open_journal(&config.state.join("delivery"), &adapters.contract)?;
    let mut archive = open_journal(&config.state.join("archive"), &adapters.contract)?;
    use crate::collector::service::{DeliveryJournalRole, report_saved_quarantines};
    report_saved_quarantines(&archive, DeliveryJournalRole::Archive, reporter).await?;
    report_saved_quarantines(&journal, DeliveryJournalRole::Delivery, reporter).await?;
    archive.bind_store(adapters.recovery.id()).await?;
    journal.bind_store(adapters.recovery.id()).await?;
    let fence = adapters.recovery.acquire().await?;
    let high = restore_diagnostic_state(&mut outbox, &*adapters.recovery, cancellation).await?;
    if cancellation.is_cancelled() {
        return Ok(FleetSummary::default());
    }
    outbox.begin_diagnostic_epoch(&fence, high).await?;
    let policies = DiagnosticPolicies::from_inventory(&config.inventory, &config.shard)?;
    drain_diagnostics(&mut outbox, &policies, cancellation, Some(&*adapters.recovery)).await?;
    if cancellation.is_cancelled() {
        return Ok(FleetSummary::default());
    }
    if source_paused && max_work.is_some() {
        return Err(CollectionStop::CancellationUnconfirmed.error());
    }
    let enrollment = if mode == SourceMode::Collect && !source_paused {
        adapters = adapters.activate_sources(config)?;
        adapters.workspace.restore_qualifications(&outbox.delivery(), Default::default(), cancellation).await?;
        let enrollment = monitoring::Enrollment::resolve(&adapters.workspace, config)?;
        enrollment.file_feeds.restore(&mut outbox, &adapters.recovery, cancellation).await?;
        health.enrollment(
            enrollment.inventory.as_ref().map(|inventory| inventory as &dyn culprit_protocol::FleetHealthInventory),
            &config.shard,
            &enrollment.summary,
        )?;
        reporter.enrollment(&enrollment.summary)?;
        outbox.begin_remote_epoch(&fence, high).await?;
        Some(enrollment)
    } else {
        None
    };
    if cancellation.is_cancelled() {
        return Ok(FleetSummary::default());
    }
    let health_sources = HealthSources {
        outbox: outbox.delivery(),
        archive: archive.health_reader(),
        analytical: journal.health_reader(),
    };
    let delivery_policy = destination::delivery_policy(adapters.destination.as_ref());
    let sink = destination::open(
        adapters.destination,
        adapters.contract.clone(),
        adapters.recovery.clone(),
        &config.state.join("scratch"),
        super::native_capture::publication_domain(adapters.workspace.shared_roster()),
    )?;
    let mut delivery = DeliveryWorker::new(
        outbox.delivery(),
        DeliveryJournals { archive: &mut archive, analytical: &mut journal },
        &*adapters.recovery,
        &sink,
        fence,
        adapters.contract,
        delivery_policy,
    )?;
    if source_paused {
        health.source_paused()?;
        reporter.source_paused(&CollectionStop::CancellationUnconfirmed.error())?;
    }
    let reporter = ObservedReporter { health, delegate: reporter };
    health.initialized()?;
    let synthesis_delivery = outbox.delivery();
    let work = async {
        if mode == SourceMode::DeliveryOnly || source_paused {
            run_delivery(&mut delivery, cancellation, &reporter).await?;
            if source_paused {
                return Err(CollectionStop::CancellationUnconfirmed.error());
            }
            return Ok(FleetSummary::default());
        }
        let enrollment = enrollment.as_ref().ok_or_else(|| CollectionStop::SourceNotReady.error())?;
        let Some(inventory) = &enrollment.inventory else {
            if max_work.is_some() {
                return Err(CollectionStop::SourceNotReady.error());
            }
            run_delivery(&mut delivery, cancellation, &reporter).await?;
            return Ok(FleetSummary::default());
        };
        let backend = enrollment.backend(&adapters.workspace);
        let fleet = FleetJournal::open(&config.state.join("fleet"), inventory, &config.shard).await?;
        let source = FleetRunner::new(&backend, inventory, &config.shard, &fleet, &mut outbox)?
            .with_recovery(&*adapters.recovery)?;
        CollectorService::new(source, delivery).run(cancellation, max_work, &reporter).await
    };
    let background = with_background(
        cancellation,
        refresh_health(health_sources, health, cancellation),
        synthesis::run(synthesis_delivery, &automatic, cancellation, health, &reporter),
    );
    with_background(cancellation, work, background).await
}

fn open_journal(path: &Path, contract: &Contract) -> Result<DeliveryJournal> {
    if path.try_exists().map_err(|_| storage())? {
        DeliveryJournal::open(path, contract.clone())
    } else {
        DeliveryJournal::create(path, contract.clone())
    }
}

struct ObservedReporter<'a> {
    health: &'a CollectorHealth,
    delegate: &'a dyn ServiceReporter,
}
impl ServiceReporter for ObservedReporter<'_> {
    fn enrollment(&self, summary: &MonitoringEnrollmentSummary) -> Result<()> {
        self.delegate.enrollment(summary)
    }
    fn synthesis(&self, turn: &crate::collector::synthesis::SynthesisTurn) -> Result<()> {
        self.delegate.synthesis(turn)
    }
    fn source_paused(&self, error: &culprit_model::error::Error) -> Result<()> {
        self.health.source_refused(error)?;
        self.delegate.source_paused(error)
    }
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        self.health.collection(event)?;
        self.delegate.collection(event)
    }
    fn delivery(&self, previous: Option<&DeliveryEntry>, result: Result<DeliveryEntry>) -> Result<()> {
        self.health.delivery(&result)?;
        self.delegate.delivery(previous, result)
    }
}
struct HealthSources {
    outbox: crate::collector::outbox::OutboxDelivery,
    archive: DeliveryHealthReader,
    analytical: DeliveryHealthReader,
}
async fn refresh_health(
    sources: HealthSources,
    health: &CollectorHealth,
    cancellation: &CollectionCancellation,
) -> Result<()> {
    while !cancellation.is_cancelled() {
        health.outbox(&sources.outbox.status(1, None).await?)?;
        health.archive_backlog(sources.archive.backlog().await?)?;
        health.backlog(sources.analytical.backlog().await?)?;
        tokio::select! {biased;_=cancellation.cancelled()=>{},_=tokio::time::sleep(std::time::Duration::from_secs(5))=>{}}
    }
    Ok(())
}

const RESTORE_PAGE_ROWS: u32 = 128;
const MAX_RESTORE_PAGES: usize = MAX_FLEET_TARGETS;

#[derive(Clone, Copy)]
enum RestorePhase {
    WorkingSet,
    PendingNativeInputs,
}

async fn restore_diagnostic_state(
    outbox: &mut Outbox,
    recovery: &dyn RecoveryStore<NativeRange>,
    cancellation: &CollectionCancellation,
) -> Result<u64> {
    let mut high = 0;
    for phase in [RestorePhase::WorkingSet, RestorePhase::PendingNativeInputs] {
        high = high.max(restore_phase(outbox, recovery, cancellation, phase).await?);
        if cancellation.is_cancelled() {
            break;
        }
    }
    Ok(high)
}

async fn restore_phase(
    outbox: &mut Outbox,
    recovery: &dyn RecoveryStore<NativeRange>,
    cancellation: &CollectionCancellation,
    phase: RestorePhase,
) -> Result<u64> {
    let mut high = 0;
    let mut cursor = None;
    let mut visited = BTreeSet::new();
    for _ in 0..MAX_RESTORE_PAGES {
        if cancellation.is_cancelled() {
            return Ok(high);
        }
        let (next, sequence) = match phase {
            RestorePhase::WorkingSet => {
                let page = restore_diagnostics_page(
                    &mut recovery::WorkspaceDiagnosticRestore(outbox),
                    recovery,
                    cursor.as_deref(),
                    RESTORE_PAGE_ROWS,
                )
                .await?;
                (page.next_cursor, page.high_sequence)
            }
            RestorePhase::PendingNativeInputs => {
                let page = restore_diagnostic_inputs_page(
                    &mut recovery::WorkspaceDiagnosticRestore(outbox),
                    recovery,
                    cursor.as_deref(),
                    RESTORE_PAGE_ROWS,
                )
                .await?;
                (page.next_cursor, page.high_sequence)
            }
        };
        high = high.max(sequence);
        let Some(next) = next else {
            return Ok(high);
        };
        if next.len() > MAX_CURSOR_BYTES || !visited.insert(next.clone()) {
            return Err(DeliveryProblem::Integrity.error());
        }
        cursor = Some(next);
    }
    Err(DeliveryProblem::Integrity.error())
}
fn private_state(path: &Path) -> Result<()> {
    if path.try_exists().map_err(|_| storage())?
        && !std::fs::symlink_metadata(path).map_err(|_| storage())?.file_type().is_dir()
    {
        return Err(DeliveryProblem::Integrity.error());
    }
    crate::private_fs::create_dir(path).map_err(|_| storage())
}
fn storage() -> culprit_model::error::Error {
    DeliveryProblem::Storage.error()
}
