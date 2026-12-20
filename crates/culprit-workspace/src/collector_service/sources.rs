//! Source profiles and native allocation are available only after successful recovery.

use super::{CollectorConfig, ServiceRun, SourceMode, file_feeds, monitoring, restore::RecoveredOutbox};
use crate::{
    Workspace,
    collector::{
        delivery::{object_store::ObjectRecoveryStore, recovery::RecoveryStore},
        fleet::{FleetBackend, FleetJournal, FleetRunner},
        outbox::Outbox,
        service::ServiceReporter,
    },
};
use culprit_auth::CredentialResolver;
use culprit_core::{evidence::NativeRange, telemetry::FleetInventory};
use culprit_model::{Result, error_detail::CollectionStop};
use culprit_protocol::FleetHealthInventory;
use std::collections::BTreeSet;

pub(super) fn bind(
    mut workspace: Workspace,
    config: &CollectorConfig,
    credentials: &dyn CredentialResolver,
) -> Result<Workspace> {
    let routes: BTreeSet<_> = config
        .inventory
        .targets
        .iter()
        .filter(|target| target.shard == config.shard)
        .map(|target| target.connection.as_str())
        .collect();
    for connection in routes {
        let stored = workspace.validate_target_route(connection)?;
        if file_feeds::file_only_route(config, connection) {
            continue;
        }
        if stored.auth.uses_token_provider()
            && let Some(profile) = config.source_credentials.get(connection)
        {
            workspace = workspace.with_connection_tokens(connection, credentials.database(profile)?)?;
        }
        workspace.validate_target(connection)?;
    }
    Ok(workspace)
}

pub(super) enum Sources {
    DeliveryOnly,
    Paused,
    Enrolled(Box<Collection>),
}

pub(super) struct Collection {
    workspace: Workspace,
    enrollment: monitoring::Enrollment,
}

pub(super) async fn activate(
    run: &ServiceRun<'_>,
    workspace: Workspace,
    credentials: &dyn CredentialResolver,
    store: &ObjectRecoveryStore,
    recovered: &mut RecoveredOutbox,
) -> Result<Option<Sources>> {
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
    let workspace = bind(workspace, run.config, credentials)?;
    workspace.restore_qualifications(&recovered.outbox.delivery(), Default::default(), run.cancellation).await?;
    if run.cancellation.is_cancelled() {
        return Ok(None);
    }
    let enrollment = monitoring::Enrollment::resolve(&workspace, run.config)?;
    enrollment.file_feeds.restore(&mut recovered.outbox, store, run.cancellation).await?;
    enable_collection(run, &enrollment, recovered).await?;
    if run.cancellation.is_cancelled() {
        return Ok(None);
    }
    Ok(Some(Sources::Enrolled(Box::new(Collection { workspace, enrollment }))))
}

/// A cancelled file restore can finish normally. A reporter may also stop the run synchronously.
pub(super) async fn enable_collection(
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

impl Sources {
    pub fn pause_reason(&self) -> Option<culprit_model::Error> {
        matches!(self, Self::Paused).then(|| CollectionStop::CancellationUnconfirmed.error())
    }

    pub async fn fleet<'a>(&'a self, run: &'a ServiceRun<'_>) -> Result<Option<Fleet<'a>>> {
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
        let backend = collection.enrollment.backend(&collection.workspace);
        let journal = FleetJournal::open(&config.state.join("fleet"), inventory, shard).await?;
        Ok(Some(Fleet { backend, inventory, shard, journal }))
    }
}

/// Keep the qualified backend and assignment lock alive throughout collection and settlement.
pub(super) struct Fleet<'a> {
    backend: monitoring::EnrolledBackend<'a>,
    inventory: &'a FleetInventory,
    shard: &'a str,
    journal: FleetJournal,
}

impl Fleet<'_> {
    pub fn runner<'a>(
        &'a self,
        outbox: &'a mut Outbox,
        store: &'a dyn RecoveryStore<NativeRange>,
    ) -> Result<FleetRunner<'a>> {
        FleetRunner::new(&self.backend, self.inventory, self.shard, &self.journal, outbox)?.with_recovery(store)
    }
}
