//! Route-scoped native ownership, shared by scans and the capture controller.
use crate::{
    Provider, ProviderCall, ProviderOperationObservation,
    connection::{CachedRouteRetirement, Connections, SavedRoute},
    operation::unless_stopped,
    store::Paths,
};
use culprit_admission::{SourceAdmission, SourceAdmissionScope, SourceGate, SourcePermit};
use culprit_model::{Roster, error::Result, error_detail::CollectionStop, locate_error};
use culprit_protocol::provider_observation::ProviderReadDisposition;
use culprit_protocol::{
    CollectionAdmissionRecord, CurrentRecoveryTarget, RecoveryLabel, RecoveryTransport, SavedAdmissionTarget,
    ScanRecoveryRoute, ScanRecoveryStatus, SourceAdmissionStart,
};
use culprit_protocol::{ConnectionTestKind, SourceShutdown};
use culprit_read::Unanswered;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, Weak},
};

pub(crate) struct SourceOperation<'a> {
    // Retire the native permit before releasing the durable owner on cancellation.
    permit: SourcePermit,
    admission: RouteAdmission<'a>,
    observation: ProviderOperationObservation,
    native_started: bool,
    /// Where the provider writes down its sessions, for an operation of the collector.
    #[cfg(feature = "collector")]
    sessions: Option<Arc<dyn culprit_protocol::lost_read::SessionJournal>>,
    _unanswered: Unanswered,
}
pub(crate) fn admission_path(paths: &Paths) -> std::path::PathBuf {
    paths.data.join("source-admission")
}

/// Only live route owners need a semaphore. The journal remains authoritative after they drop.
#[derive(Default)]
pub(crate) struct SourceGates(Mutex<BTreeMap<SourceAdmissionScope, Weak<SourceGate>>>);

impl SourceGates {
    fn get(&self, scope: SourceAdmissionScope) -> Arc<SourceGate> {
        let mut gates = self.0.lock().unwrap_or_else(|poison| poison.into_inner());
        gates.retain(|_, gate| gate.strong_count() != 0);
        if let Some(gate) = gates.get(&scope).and_then(Weak::upgrade) {
            return gate;
        }
        let gate = Arc::new(SourceGate::default());
        gates.insert(scope, Arc::downgrade(&gate));
        gate
    }
}

/// What this process has learned about the way to each server: whether a proxy may answer the logins.
#[cfg(feature = "collector")]
#[derive(Default)]
pub(crate) struct SeenLogins(Mutex<BTreeMap<String, Arc<culprit_admission::EqualLogins>>>);

#[cfg(feature = "collector")]
impl Connections<'_> {
    /// Every connection that leads to one address in the same way shares what its logins show.
    pub(crate) fn logins_of(&self, route: &SavedRoute) -> Arc<culprit_admission::EqualLogins> {
        let crate::store::StoredConnection { engine, host, port, ssh, .. } = &route.stored;
        let way = format!("{engine:?} {host:?} {port:?} {ssh:?}");
        self.seen_logins.0.lock().unwrap_or_else(|poison| poison.into_inner()).entry(way).or_default().clone()
    }
}

pub(crate) struct RouteAdmission<'a> {
    pub(crate) journal: SourceAdmission,
    pub(crate) gate: Arc<SourceGate>,
    cached: Option<CachedRouteRetirement<'a>>,
}

impl Drop for RouteAdmission<'_> {
    fn drop(&mut self) {
        // Another Workspace can acknowledge the durable record. Never leave a local cached native
        // owner available for reuse after an uncertain or cancelled operation.
        if self.gate.is_closed()
            && let Some(cached) = &self.cached
        {
            cached.retire();
        }
    }
}

pub(crate) enum OperationRoute<'a> {
    Saved { route: &'a SavedRoute, test: Option<ConnectionTestKind>, transport: RecoveryTransport },
    Draft { invocation_id: String },
}

impl<'a> OperationRoute<'a> {
    pub(crate) fn saved(route: &'a SavedRoute) -> Self {
        let transport = crate::ssh::recovery_transport(route.stored.ssh.as_ref(), false);
        Self::Saved { route, test: None, transport }
    }

    fn scope(&self) -> SourceAdmissionScope {
        match self {
            Self::Saved { route, .. } => SourceAdmissionScope::saved(&route.stored.id),
            Self::Draft { .. } => SourceAdmissionScope::unsaved(),
        }
    }

    pub(crate) fn start(&self) -> SourceAdmissionStart {
        match self {
            Self::Saved { route, test, transport } => SourceAdmissionStart::Saved {
                target: SavedAdmissionTarget {
                    route: scan_recovery_route(route),
                    engine: route.stored.engine.clone(),
                    host: RecoveryLabel::from_configured(&route.stored.host),
                    port: route.stored.port,
                    database: route.stored.database.as_deref().and_then(RecoveryLabel::from_configured),
                    transport: transport.clone(),
                },
                test: *test,
            },
            Self::Draft { invocation_id } => SourceAdmissionStart::Draft { invocation_id: invocation_id.clone() },
        }
    }

    pub(crate) fn require_current(&self, connections: &Connections<'_>) -> Result<()> {
        match self {
            Self::Saved { route, .. } => connections.require_current_route(route),
            Self::Draft { .. } => Ok(()),
        }
    }
}

impl crate::Workspace {
    pub(crate) fn collection_admission_path(&self) -> std::path::PathBuf {
        admission_path(&self.paths)
    }
    /// Oldest pending observation, for callers that only need to detect outstanding work.
    pub async fn collection_admission_status(&self) -> Result<culprit_protocol::CollectionAdmissionStatus> {
        SourceAdmission::inspect(self.collection_admission_path()).await
    }

    pub async fn collection_admission_summary(&self) -> Result<Vec<CollectionAdmissionRecord>> {
        SourceAdmission::pending_records(self.collection_admission_path()).await
    }

    /// An owner may inspect historical work even after the captured alias has been reused.
    pub async fn scan_recovery_status(&self, target: &ScanRecoveryRoute) -> Result<ScanRecoveryStatus> {
        crate::store::validate_name(&target.connection_id)?;
        let scope = SourceAdmissionScope::saved(&target.connection_id);
        let record = SourceAdmission::inspect_scope(self.collection_admission_path(), scope).await?;
        let current = self.current_scan_recovery_route(&target.connection_id);
        let original = record.original_target.as_ref();
        let can_retry = matches!(&current, Ok(Some(current)) if current == target)
            && original.is_none_or(|original| original.route == *target && !original.transport.uses_draft());
        let current_target = recovery_target(current, original.map_or(target, |original| &original.route));
        Ok(ScanRecoveryStatus { record, current_target, can_retry })
    }

    /// The journal remains readable when declaration or revision lookup fails.
    pub fn current_recovery_target(&self, original: &ScanRecoveryRoute) -> CurrentRecoveryTarget {
        recovery_target(self.current_scan_recovery_route(&original.connection_id), original)
    }

    /// Compare a historical start with the row that still owns its stable ID.
    pub fn current_scan_recovery_route(&self, connection_id: &str) -> Result<Option<ScanRecoveryRoute>> {
        let Some((name, row)) = self.store.find_by_id(connection_id)? else { return Ok(None) };
        let revision = self.connections().revision_for(&name, &row)?;
        Ok(Some(ScanRecoveryRoute { connection_id: row.id, name, revision }))
    }

    pub async fn acknowledge_scan_quiescence(
        &self,
        original: &SavedAdmissionTarget,
        observation_id: &str,
    ) -> Result<()> {
        crate::store::validate_name(&original.route.connection_id)?;
        SourceAdmission::acknowledge_saved_start(self.collection_admission_path(), original, observation_id, |scope| {
            Some(self.source_gates.get(scope.clone()))
        })
        .await
    }

    /// Acknowledge one exact observation from the workspace summary.
    pub async fn acknowledge_collection_quiescence(&self, observation_id: &str) -> Result<()> {
        SourceAdmission::acknowledge(self.collection_admission_path(), observation_id, |scope| {
            Some(self.source_gates.get(scope.clone()))
        })
        .await
    }
    #[cfg(all(test, feature = "collector"))]
    pub(crate) fn source_gate_for(&self, name: &str) -> Arc<SourceGate> {
        self.source_gates.get(SourceAdmissionScope::saved(&self.store.get(name).unwrap().id))
    }

    #[cfg(test)]
    pub(crate) fn route_admission_path(&self, name: &str) -> std::path::PathBuf {
        SourceAdmissionScope::saved(&self.store.get(name).unwrap().id).directory(&self.collection_admission_path())
    }
}

fn recovery_target(current: Result<Option<ScanRecoveryRoute>>, original: &ScanRecoveryRoute) -> CurrentRecoveryTarget {
    match current {
        Ok(Some(current)) => {
            let matches_original = current == *original;
            CurrentRecoveryTarget::Known { name: current.name, matches_original }
        }
        Ok(None) => CurrentRecoveryTarget::Absent,
        Err(_) => CurrentRecoveryTarget::Unknown,
    }
}

pub(crate) fn scan_recovery_route(route: &SavedRoute) -> ScanRecoveryRoute {
    ScanRecoveryRoute {
        connection_id: route.stored.id.clone(),
        name: route.name.clone(),
        revision: route.revision.clone(),
    }
}

enum ProviderRef {
    Owned(Box<dyn Provider>),
    #[cfg(feature = "collector")]
    Shared(std::sync::Arc<dyn Provider>),
}

#[must_use]
pub(crate) struct ObservedProvider<'a> {
    provider: ProviderRef,
    operation: SourceOperation<'a>,
    connections: Connections<'a>,
    route: SavedRoute,
}
impl ObservedProvider<'_> {
    /// Where the provider writes down its sessions.
    #[cfg(feature = "collector")]
    pub(crate) fn sessions(&self) -> Option<&dyn culprit_protocol::lost_read::SessionJournal> {
        self.operation.sessions.as_deref()
    }
    pub fn provider(&self) -> &dyn Provider {
        match &self.provider {
            ProviderRef::Owned(provider) => provider.as_ref(),
            #[cfg(feature = "collector")]
            ProviderRef::Shared(provider) => provider.as_ref(),
        }
    }
    /// Settle the work, then hand over what was read. Refused if the connection is no longer the one it was read from.
    pub async fn finish<T>(self, result: Result<T>) -> Result<T> {
        self.finish_settled(result).await?
    }
    /// Like `finish`. The outer error means the source may still be working.
    pub(crate) async fn finish_settled<T>(self, result: Result<T>) -> Result<Result<T>> {
        let (connections, route) = (self.connections, self.route.clone());
        let settled = self.settle(result).await?;
        Ok(connections.require_current_route(&route).and(settled))
    }
    /// For work that changed the server: what happened is reported even if the connection has changed since.
    pub(crate) async fn finish_effect<T>(self, result: Result<T>) -> Result<T> {
        self.settle(result).await?
    }
    async fn settle<T>(self, result: Result<T>) -> Result<Result<T>> {
        let shutdown = self.provider().source_shutdown();
        self.operation.finish_call(result, shutdown).await.into_settled()
    }
}
/// Checks again whether a read that a fleet asked for may start, and says until when. The collector's own disk can take any
/// time, so this follows each wait for it.
type RenewAdmission<'a> = &'a (dyn Fn() -> Result<tokio::time::Instant> + Send + Sync);

impl<'a> Connections<'a> {
    pub(crate) async fn observed_provider_at_route_in(
        &self,
        route: &crate::connection::SavedRoute,
        roster: &Roster,
    ) -> Result<ObservedProvider<'a>> {
        let operation = self.source_operation_on(route, ProviderOperationObservation::unobserved()).await?;
        let provider = match unless_stopped(self.provider_at_route_in(route, roster)).await {
            Ok(provider) => ProviderRef::Owned(provider),
            Err(error) => return operation.finish(Err(error), SourceShutdown::Quiescent).await,
        };
        let observed = ObservedProvider { provider, operation, connections: *self, route: route.clone() };
        if let Err(error) = self.require_current_route(route) {
            return observed.finish(Err(error)).await;
        }
        Ok(observed)
    }

    #[cfg(feature = "collector")]
    pub(crate) async fn observed_provider_admitted_on(
        &self,
        route: &SavedRoute,
        admission: &culprit_native_collector::collector::fleet::FleetSourceAdmission<'_>,
        budget: &culprit_protocol::CollectionBudget,
        roster: &Roster,
    ) -> Result<ObservedProvider<'a>> {
        let route = route.clone().for_collection();
        let renew = || {
            let window = admission.start.renew(budget)?;
            window.check_start().map(|()| window.start_before())
        };
        let operation = self
            .begin_source_operation(
                &OperationRoute::saved(&route),
                Some(&renew),
                ProviderOperationObservation::unobserved(),
            )
            .await?;
        let result = self.provider_admitted_on(&route, admission, roster).await;
        match result {
            Ok(provider) => {
                if let (Some(sessions), Ok(telemetry)) = (&operation.sessions, provider.telemetry()) {
                    telemetry.journal_sessions(sessions.clone());
                }
                let provider = ProviderRef::Shared(provider);
                let observed = ObservedProvider { provider, operation, connections: *self, route: route.clone() };
                if let Err(error) = self.require_current_route(&route) {
                    return observed.finish(Err(error)).await;
                }
                Ok(observed)
            }
            Err(error) => operation.finish(Err(error), SourceShutdown::Quiescent).await,
        }
    }

    pub(crate) async fn source_operation_on(
        &self,
        route: &SavedRoute,
        observation: ProviderOperationObservation,
    ) -> Result<SourceOperation<'a>> {
        self.begin_source_operation(&OperationRoute::saved(route), None, observation).await
    }

    #[cfg(feature = "collector")]
    pub(crate) async fn acquire_saved_source(&self, route: &SavedRoute, scheduled: bool) -> Result<RouteAdmission<'a>> {
        self.acquire_source(&OperationRoute::saved(route), scheduled).await
    }

    async fn acquire_source(&self, route: &OperationRoute<'_>, scheduled: bool) -> Result<RouteAdmission<'a>> {
        route.require_current(self)?;
        let scope = route.scope();
        let journal = SourceAdmission::acquire(admission_path(self.paths), scope.clone()).await;
        route.require_current(self)?;
        let journal = journal.map_err(|error| {
            // A scheduled route fenced by an earlier owner is unavailable before dispatch. The
            // fleet still treats an uncertain shutdown of work it actually started as fatal.
            if scheduled && CollectionStop::from_error(&error) == CollectionStop::CancellationUnconfirmed {
                error.with_detail(culprit_model::error::ErrorDetail::CollectionStopped(
                    CollectionStop::SourceUnavailable,
                ))
            } else {
                error
            }
        })?;
        let gate = self.source_gates.get(scope);
        let cached = match route {
            OperationRoute::Saved { route, .. } => Some(self.cached_route_retirement(route)),
            OperationRoute::Draft { .. } => None,
        };
        Ok(RouteAdmission { journal, gate, cached })
    }

    pub(crate) async fn begin_source_operation(
        &self,
        route: &OperationRoute<'_>,
        admitted: Option<RenewAdmission<'_>>,
        observation: ProviderOperationObservation,
    ) -> Result<SourceOperation<'a>> {
        let start = route.start();
        let association = start.association();
        if !association.is_valid() {
            return Err(CollectionStop::InvalidPage.error());
        }
        observation.require_open()?;
        let admission = self.acquire_source(route, admitted.is_some()).await?;
        #[cfg(test)]
        BEFORE_SOURCE_GATE.with(|hook| {
            if let Some(notify) = hook.take() {
                notify.notify_one();
            }
        });
        let mut permit = match admitted {
            Some(renew) => tokio::time::timeout_at(renew()?, admission.gate.acquire())
                .await
                .map_err(|_| locate_error!(CollectionStop::AdmissionExpired.error(), "source.admission.deadline"))??,
            None => admission.gate.acquire().await?,
        };
        observation.require_open()?;
        route.require_current(self)?;
        observation.bind_route(association);
        let id = match observation.observation_id() {
            Some(id) => id,
            None => culprit_admission::observation_identity()?.observation_id,
        };
        // From here on, a caller who no longer wants the read stays until it's settled.
        let unanswered = Unanswered::begin();
        #[cfg(feature = "collector")]
        let sessions = match (&admitted, route) {
            (Some(_), OperationRoute::Saved { route, .. }) => {
                Some(admission.journal.started_on(id, start, self.idle_sessions(route), self.logins_of(route)).await?)
            }
            _ => admission.journal.started(id, start).await.map(|()| None)?,
        };
        #[cfg(not(feature = "collector"))]
        admission.journal.started(id, start).await?;
        // A start record is bookkeeping until the exact saved revision is checked again after the write.
        let authorized = route
            .require_current(self)
            .and_then(|_| observation.require_open())
            .and_then(|()| admitted.map_or(Ok(()), |renew| renew().map(drop)));
        if let Err(error) = authorized {
            admission.journal.confirmed_quiet().await?;
            return Err(error);
        }
        permit.begin()?;
        observation.admitted();
        Ok(SourceOperation {
            permit,
            admission,
            observation,
            native_started: false,
            #[cfg(feature = "collector")]
            sessions,
            _unanswered: unanswered,
        })
    }
}

#[cfg(test)]
thread_local! {
    static BEFORE_SOURCE_GATE: std::cell::Cell<Option<std::sync::Arc<tokio::sync::Notify>>> = const { std::cell::Cell::new(None) };
}
impl<'a> SourceOperation<'a> {
    pub(crate) fn observation(&self) -> &ProviderOperationObservation {
        &self.observation
    }
    pub(crate) fn native_started(&mut self) {
        self.native_started = true;
        self.observation.native_started();
    }
    pub async fn finish<T>(self, result: Result<T>, shutdown: SourceShutdown) -> Result<T> {
        self.finish_call(result, shutdown).await.into_result()
    }
    pub(crate) async fn finish_call<T>(mut self, result: Result<T>, shutdown: SourceShutdown) -> ProviderCall<T> {
        let uncertain = shutdown == SourceShutdown::Unconfirmed
            || result.as_ref().err().is_some_and(culprit_read::shutdown_unknown);
        let shutdown = if uncertain { SourceShutdown::Unconfirmed } else { SourceShutdown::Quiescent };
        let (settlement, finalization) = self.settle(shutdown).await;
        let disposition = if settlement == SourceShutdown::Unconfirmed {
            ProviderReadDisposition::Unconfirmed
        } else if self.native_started {
            ProviderReadDisposition::Quiescent
        } else {
            ProviderReadDisposition::NotStarted
        };
        let acquisition = self.observation.source_finished(&result, disposition, finalization.clone());
        ProviderCall::completed(result, finalization, acquisition)
    }
    async fn settle(&mut self, shutdown: SourceShutdown) -> (SourceShutdown, Result<()>) {
        if let Err(error) = self.permit.settle(shutdown) {
            return (SourceShutdown::Unconfirmed, Err(error));
        }
        if shutdown == SourceShutdown::Unconfirmed {
            return (shutdown, Err(CollectionStop::CancellationUnconfirmed.error()));
        }
        (shutdown, self.admission.journal.confirmed_quiet().await)
    }
}

#[cfg(all(test, feature = "collector"))]
mod tests;
