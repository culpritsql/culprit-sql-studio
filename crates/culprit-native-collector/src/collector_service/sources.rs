//! Source profiles and native allocation are available only after successful recovery.

use super::{
    CollectorConfig, ServiceRun, SourceHost, SourceMode, SourceWorkers, file_feeds, monitoring,
    restore::RecoveredOutbox,
};
use crate::collector::{
    delivery::{object_store::ObjectRecoveryStore, recovery::RecoveryStore},
    fleet::{FleetJournal, FleetRunner, saved_inventory},
    outbox::Outbox,
    service::ServiceReporter,
};
use culprit_auth::CredentialResolver;
use culprit_core::{evidence::NativeRange, telemetry::FleetInventory};
use culprit_model::{Error, Result, error_detail::CollectionStop};
use culprit_protocol::FleetHealthInventory;
use std::collections::{BTreeMap, BTreeSet};

/// The folder of the fleet's journal inside the state directory.
pub(super) const FLEET_STATE: &str = "fleet";

/// Give each connection its own credentials. The ones that can't be used are returned with the reason.
pub(super) fn bind<H: SourceHost>(
    host: &mut H,
    config: &CollectorConfig,
    credentials: &dyn CredentialResolver,
) -> BTreeMap<String, Error> {
    let assigned = config.inventory.targets.iter().filter(|target| target.shard == config.shard);
    let connections: BTreeSet<_> = assigned.map(|target| target.connection.as_str()).collect();
    let refusal =
        |connection: &str| Some((connection.to_owned(), bind_one(host, config, credentials, connection).err()?));
    connections.into_iter().filter_map(refusal).collect()
}

/// This reads saved settings only, never the network, a token file or a password. Whatever can fail for a while belongs
/// to the read, because a connection that is refused here stays unread until the next start.
fn bind_one<H: SourceHost>(
    host: &mut H,
    config: &CollectorConfig,
    credentials: &dyn CredentialResolver,
    connection: &str,
) -> Result<()> {
    let auth = host.checked_auth(connection)?;
    if file_feeds::file_only_route(config, connection) {
        return Ok(());
    }
    if auth.uses_token_provider()
        && let Some(profile) = config.source_credentials.get(connection)
    {
        host.bind_tokens(connection, credentials.database(profile)?)?;
    }
    host.validate_target(connection)
}

pub(super) enum Sources<H> {
    DeliveryOnly,
    Enrolled(Box<Collection<H>>),
}

pub(super) struct Collection<H> {
    host: H,
    enrollment: monitoring::Enrollment,
}

pub(super) async fn activate<H: SourceHost>(
    run: &ServiceRun<'_>,
    mut host: H,
    credentials: &dyn CredentialResolver,
    store: &ObjectRecoveryStore,
    recovered: &mut RecoveredOutbox,
) -> Result<Option<Sources<H>>> {
    if run.cancellation.is_cancelled() {
        return Ok(None);
    }
    if run.mode == SourceMode::DeliveryOnly {
        return Ok(Some(Sources::DeliveryOnly));
    }
    let unusable = bind(&mut host, run.config, credentials);
    host.restore_approvals(&recovered.outbox.delivery(), Default::default(), run.cancellation).await?;
    if run.cancellation.is_cancelled() {
        return Ok(None);
    }
    let (state, shard) = (run.config.state.join(FLEET_STATE), run.config.shard.clone());
    let saved = host.workers().run(move || saved_inventory(&state, &shard)).await?;
    let enrollment = monitoring::Enrollment::resolve_knowing(&host, run.config, monitoring::Known { unusable, saved })?;
    enrollment.file_feeds.restore(&mut recovered.outbox, store, run.cancellation).await?;
    enable_collection(run, &enrollment, recovered).await?;
    if run.cancellation.is_cancelled() {
        return Ok(None);
    }
    Ok(Some(Sources::Enrolled(Box::new(Collection { host, enrollment }))))
}

/// A cancelled file restore can finish normally. A reporter may also stop the run synchronously.
pub async fn enable_collection(
    run: &ServiceRun<'_>,
    enrollment: &monitoring::Enrollment,
    recovered: &mut RecoveredOutbox,
) -> Result<()> {
    if run.cancellation.is_cancelled() {
        return Ok(());
    }
    run.observed.health.enrollment(
        enrollment.inventory.as_ref().map(|inventory| inventory as &dyn FleetHealthInventory),
        &run.config.shard,
        &enrollment.summary,
    )?;
    run.observed.enrollment(&enrollment.summary)?;
    if run.cancellation.is_cancelled() || enrollment.inventory.is_none() {
        return Ok(());
    }
    recovered.enable_capture().await
}

impl<H: SourceHost> Sources<H> {
    pub async fn fleet<'a>(&'a self, run: &'a ServiceRun<'_>) -> Result<Option<Fleet<'a, H>>> {
        let Self::Enrolled(collection) = self else {
            return Ok(None);
        };
        let Some(inventory) = &collection.enrollment.inventory else {
            return match run.max_work {
                Some(_) => Err(CollectionStop::SourceNotReady.error()),
                None => Ok(None),
            };
        };
        let config = run.config;
        let shard = &config.shard;
        let backend = collection.enrollment.backend(&collection.host);
        let journal = FleetJournal::open(&config.state.join(FLEET_STATE), inventory, shard).await?;
        Ok(Some(Fleet { backend, inventory, shard, journal }))
    }
}

/// Keep the qualified backend and assignment lock alive throughout collection and settlement.
pub(super) struct Fleet<'a, H> {
    backend: monitoring::EnrolledBackend<'a, H>,
    inventory: &'a FleetInventory,
    shard: &'a str,
    journal: FleetJournal,
}

impl<H: SourceHost> Fleet<'_, H> {
    pub fn runner<'a>(
        &'a self,
        outbox: &'a mut Outbox,
        store: &'a dyn RecoveryStore<NativeRange>,
    ) -> Result<FleetRunner<'a>> {
        FleetRunner::new(&self.backend, self.inventory, self.shard, &self.journal, outbox)?.with_recovery(store)
    }
}
