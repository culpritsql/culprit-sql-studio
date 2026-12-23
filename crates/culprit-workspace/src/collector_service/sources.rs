//! Source profiles and native allocation are available only after successful recovery.

use super::{CollectorConfig, ServiceRun, SourceHost, SourceMode, file_feeds, monitoring, restore::RecoveredOutbox};
use crate::collector::{
    delivery::{object_store::ObjectRecoveryStore, recovery::RecoveryStore},
    fleet::{FleetJournal, FleetRunner},
    outbox::Outbox,
    service::ServiceReporter,
};
use culprit_auth::CredentialResolver;
use culprit_core::{evidence::NativeRange, telemetry::FleetInventory};
use culprit_model::{Result, error_detail::CollectionStop};
use culprit_protocol::FleetHealthInventory;
use std::collections::BTreeSet;

pub(super) fn bind<H: SourceHost>(
    mut host: H,
    config: &CollectorConfig,
    credentials: &dyn CredentialResolver,
) -> Result<H> {
    let routes: BTreeSet<_> = config
        .inventory
        .targets
        .iter()
        .filter(|target| target.shard == config.shard)
        .map(|target| target.connection.as_str())
        .collect();
    for connection in routes {
        let auth = host.checked_auth(connection)?;
        if file_feeds::file_only_route(config, connection) {
            continue;
        }
        if auth.uses_token_provider()
            && let Some(profile) = config.source_credentials.get(connection)
        {
            host = host.with_tokens(connection, credentials.database(profile)?)?;
        }
        host.validate_target(connection)?;
    }
    Ok(host)
}

pub(super) enum Sources<H> {
    DeliveryOnly,
    Paused,
    Enrolled(Box<Collection<H>>),
}

pub(super) struct Collection<H> {
    host: H,
    enrollment: monitoring::Enrollment,
}

pub(super) async fn activate<H: SourceHost>(
    run: &ServiceRun<'_>,
    host: H,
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
    if recovered.has_source_debt() {
        return match run.max_work {
            Some(_) => Err(CollectionStop::CancellationUnconfirmed.error()),
            None => Ok(Some(Sources::Paused)),
        };
    }
    let host = bind(host, run.config, credentials)?;
    host.restore_approvals(&recovered.outbox.delivery(), Default::default(), run.cancellation).await?;
    if run.cancellation.is_cancelled() {
        return Ok(None);
    }
    let enrollment = monitoring::Enrollment::resolve(&host, run.config)?;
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
    pub fn pause_reason(&self) -> Option<culprit_model::Error> {
        matches!(self, Self::Paused).then(|| CollectionStop::CancellationUnconfirmed.error())
    }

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
        let journal = FleetJournal::open(&config.state.join("fleet"), inventory, shard).await?;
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
