//! Source-neutral native acceptance reuses the SAME Outbox/archive EOF and installed Gold synthesis owners.
use super::*;
use crate::{NewConnection, secrets::Memory};
use culprit_collector_host::fleet::enrollment::SEQUENCES_PERIOD_SECONDS;
use culprit_model::{AuthKind, Environment};
use culprit_protocol::{FleetCollectionEvent, collector_fleet::MonitoringPolicy, connection::ConnectionSpec};
use std::{path::Path, sync::Arc, time::Duration};
pub(super) mod archive;
pub(super) mod clock;
pub(super) mod history;
pub(super) mod idle_holder;
pub(super) mod synthesis;
pub(super) mod told;
pub(super) mod watch;

/// A collector that knows this one server and nothing else, as right after its installation.
pub(super) fn configured_workspace(
    source: &ConnectionSpec,
    password_env: &str,
    directory: &Path,
    connection: &str,
) -> (CollectorConfig, Workspace) {
    let mut config = super::super::config_without_connection(directory);
    config.source_credentials.clear();
    config.monitoring = MonitoringPolicy::default();
    let target = &mut config.inventory.targets[0];
    target.id = connection.into();
    target.connection = connection.into();
    target.admission_group = "owned-native-instance".into();
    target.schedules.clear();
    let workspace =
        Workspace::open_in(&config.workspace, std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
            .with_secrets(Arc::new(Memory::default()))
            .unwrap();
    let engine = source.engine.clone().unwrap();
    let input = format!(
        "{engine}://{}@127.0.0.1:{}/{}?sslmode={}",
        source.user.as_ref().unwrap(),
        source.port.unwrap(),
        source.database.as_ref().unwrap(),
        source.options["sslmode"],
    );
    workspace
        .connections()
        .add(NewConnection {
            name: connection.into(),
            input: input.into(),
            engine: Some(engine),
            environment: Environment::Local,
            auth: Some(AuthKind::PASSWORD),
            password_env: Some(password_env.into()),
            ..Default::default()
        })
        .unwrap();
    (config, workspace)
}

/// The polls that find incidents run each minute by default. Settings and counters wait longer.
pub(super) fn default_period(schedule: &str) -> u32 {
    match schedule.split_once('.') {
        Some((_, "activity" | "deadlock-history")) => MIN_ACTIVITY_POLL_SECONDS,
        Some((_, "tables" | "indexes")) => CATALOG_PERIOD_SECONDS,
        Some((_, "sequences")) => SEQUENCES_PERIOD_SECONDS,
        _ => STANDARD_PERIOD_SECONDS,
    }
}

mod case {
    use culprit_model::{error::Result, error_detail::CollectionStop};

    use super::*;
    pub fn require_active(cancellation: &CancellationToken) -> Result<()> {
        if cancellation.is_cancelled() { Err(CollectionStop::Cancelled.error()) } else { Ok(()) }
    }
    pub async fn admitted<T>(
        cancellation: &CancellationToken,
        work: impl std::future::Future<Output = Result<T>>,
    ) -> Result<T> {
        require_active(cancellation)?;
        work.await
    }
}
