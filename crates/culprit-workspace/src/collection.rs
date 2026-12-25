//! Workspace authentication composes with the source-independent capture controller.
use crate::{SourceProfileAdmission, TelemetryRequest};
use culprit_core::telemetry::BuiltinCaptureFiles;
use culprit_core::telemetry::RecipeExecutionAdmission;
use culprit_protocol::connection_control::CollectorCaptureOutcome;
mod history;
mod overhead;
mod qualification;
pub use overhead::inspect_source_overhead;
#[cfg(test)]
mod tests;
use crate::{Connections, SelectedConnection, Workspace, connection::SavedRoute, source_operation::RouteAdmission};
use culprit_admission::SourceAdmission;
use culprit_core::telemetry::{
    CollectionManifest, CollectionRequest, DiagnosticInvestigationLineage, TelemetryRecord, TelemetrySource,
};
use culprit_model::{
    error::Result,
    error_detail::{CollectionStop, OutboxProblem},
};
use culprit_native_collector::collector::capture;
use culprit_native_collector::collector::capture::SourceFactory;
use culprit_native_collector::collector::fleet::FleetSourceAdmission;
use culprit_native_collector::collector::fleet::{FleetCaptureOutcome, FleetMetadataResult};
use culprit_native_collector::collector::outbox::Outbox;
use culprit_protocol::collector_fleet::DiagnosticAttemptReceipt;
use culprit_protocol::connection_control::AttemptPurpose;
use culprit_protocol::lost_read::SessionJournal;
use std::{
    path::Path,
    sync::{Arc, Mutex},
};
use tokio_util::sync::CancellationToken;

/// What to collect from: a connection that is already looked up, or a name to look up when the collection starts.
pub enum CollectFrom<'a> {
    Named(&'a str),
    Selected(&'a SelectedConnection<'a>),
}
impl<'a> From<&'a str> for CollectFrom<'a> {
    fn from(name: &'a str) -> Self {
        Self::Named(name)
    }
}
impl<'a> From<&'a SelectedConnection<'a>> for CollectFrom<'a> {
    fn from(connection: &'a SelectedConnection<'a>) -> Self {
        Self::Selected(connection)
    }
}
impl CollectFrom<'_> {
    fn route(&self, connections: &Connections<'_>) -> Result<SavedRoute> {
        let route = match self {
            Self::Named(name) => connections.saved_route(name),
            Self::Selected(connection) => connection.route(),
        };
        Ok(route?.for_collection())
    }
}

struct AuthenticatedSource<'a> {
    workspace: &'a Workspace,
    admission: &'a SourceAdmission,
    observation_id: &'a str,
    /// Where the provider writes down each session of this read, once the read's own record exists.
    sessions: Mutex<Option<Arc<dyn SessionJournal>>>,
    selection: SourceSelection<'a>,
    route: &'a SavedRoute,
}
enum SourceSelection<'a> {
    Ordinary { admitted: Option<&'a FleetSourceAdmission<'a>> },
    Qualification { registration: &'a crate::ProviderRegistration },
}
impl SourceSelection<'_> {
    fn admission(&self) -> Option<&FleetSourceAdmission<'_>> {
        match self {
            Self::Ordinary { admitted } => *admitted,
            Self::Qualification { .. } => None,
        }
    }
}
#[async_trait::async_trait]
impl SourceFactory<culprit_core::telemetry::BuiltinCaptureFiles> for AuthenticatedSource<'_> {
    fn capture_admission(
        &self,
    ) -> std::sync::Arc<dyn capture::CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>> {
        self.workspace.capture_admission()
    }

    fn admission(&self) -> Option<&capture::ReadAdmission<'_>> {
        self.selection.admission().map(|admitted| &admitted.start)
    }
    /// After a crash, this record says that the read may still run.
    async fn record_start(&self) -> Result<Option<Arc<dyn SessionJournal>>> {
        let connections = self.workspace.connections();
        connections.require_current_route(self.route)?;
        let start = crate::source_operation::OperationRoute::saved(self.route).start();
        let idle = connections.idle_sessions(self.route);
        let sessions = self.admission.started_on(self.observation_id.to_owned(), start, idle).await?;
        *self.sessions.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(sessions.clone());
        Ok(Some(sessions))
    }
    fn investigation_intent(&self) -> Option<&culprit_core::telemetry::DiagnosticInvestigationIntent> {
        self.selection.admission().and_then(|admitted| admitted.investigation.as_ref())
    }
    fn authorize_observation(&self) -> Result<()> {
        self.workspace.connections().require_current_route(self.route)
    }

    async fn open(&self, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        let admitted = self.selection.admission();
        if let Some(admitted) = admitted {
            admitted.start.window()?.check_start()?;
        }
        let route = self.route;
        let connections = self.workspace.connections();
        connections.require_current_route(route)?;
        let profile_registration = admitted
            .and_then(|value| value.profile.as_ref())
            .map(|profile| connections.profile_registration_in(&route.name, request, profile, self.workspace.roster()))
            .transpose()?;
        let builtin = if let Some(intent) = admitted.and_then(|admitted| admitted.investigation.as_ref()) {
            if let RecipeExecutionAdmission::BuiltinSafety { policy, scope, .. } = &intent.qualification {
                if !DiagnosticInvestigationLineage::from_intent(intent)?.matches_request(request) {
                    return Err(CollectionStop::SourceChanged.error());
                }
                if !connections.connection_registration_at(&route.name, &route.stored)?.verify_builtin_safety(policy)? {
                    return Err(CollectionStop::SourceChanged.error());
                }
                Some(SourceProfileAdmission::for_builtin(
                    route.revision.clone(),
                    policy.as_ref().clone(),
                    Some(scope.as_ref().clone()),
                    request.budget.clone(),
                    || true,
                )?)
            } else {
                None
            }
        } else {
            None
        };
        let provider = match &self.selection {
            SourceSelection::Qualification { registration } => {
                return connections
                    .qualification_source_at_route(route, registration, request, self.workspace.roster())
                    .await;
            }
            SourceSelection::Ordinary { admitted: Some(admitted) } => {
                connections.provider_admitted_on(route, admitted, self.workspace.roster()).await?
            }
            SourceSelection::Ordinary { admitted: None } => {
                std::sync::Arc::from(connections.provider_at_route_in(route, self.workspace.roster()).await?)
            }
        };
        let sessions = self.sessions.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        if let (Some(sessions), Ok(telemetry)) = (sessions, provider.telemetry()) {
            telemetry.journal_sessions(sessions);
        }
        if let Some(admitted) = admitted {
            admitted.start.window()?.check_start()?;
        }
        connections.require_current_route(route)?;
        let source = if let (Some(registration), Some(profile)) =
            (profile_registration, admitted.and_then(|value| value.profile.as_ref()))
        {
            let bound = connections.bound_profile_in(&route.name, request, profile, self.workspace.roster())?;
            let bound = match admitted.and_then(|admission| admission.definitions.as_ref()) {
                Some(index) => bound.with_history_definitions(index.clone()),
                None => bound,
            };
            registration.profile_source(provider.as_ref(), request, &bound)
        } else if let Some(profile) = builtin {
            provider.telemetry()?.telemetry_source(TelemetryRequest::Profiled { request, profile: &profile })
        } else {
            provider.telemetry()?.telemetry_source(TelemetryRequest::Ordinary(request))
        }?;
        // Only a registered read has declared what its login needs, and only an engine that it can answer to knows it.
        let registration = connections.connection_registration_at(&route.name, &route.stored)?;
        let recipe = registration.telemetry_recipes().iter().find(|recipe| recipe.accepts(request));
        let rights = match (recipe, provider.telemetry()) {
            (Some(recipe), Ok(telemetry)) => telemetry.telemetry_rights(&recipe.id),
            _ => &[],
        };
        Ok(culprit_read::with_declared_rights(source, rights))
    }
}

impl Workspace {
    pub async fn discover_resources(
        &self,
        name: &str,
        request: &culprit_protocol::ResourceDiscoveryRequest,
    ) -> Result<Vec<culprit_core::telemetry::CollectionResource>> {
        request.budget.validate()?;
        let connections = self.connections();
        let route = connections.saved_route(name)?;
        let observed = connections.observed_provider_at_route_in(&route, self.roster()).await?;
        let result = match observed.provider().telemetry() {
            Ok(telemetry) => telemetry.telemetry_resources(request).await,
            Err(error) => Err(error),
        }
        .and_then(|resources| {
            request.validate_result(&resources)?;
            if resources.iter().any(|resource| resource.identity.engine != observed.provider().engine().id()) {
                return Err(culprit_model::error_detail::CollectionStop::InvalidPage.error());
            }
            Ok(resources)
        });
        observed.finish(result).await
    }

    pub async fn discover_intervals(
        &self,
        name: &str,
        request: &culprit_protocol::collector_fleet::IntervalDiscoveryRequest,
    ) -> Result<culprit_protocol::collector_fleet::IntervalDiscoveryPage> {
        self.read_history(name, request, None).await.map_err(|failure| failure.error)
    }
    pub(crate) async fn discover_intervals_admitted(
        &self,
        name: &str,
        request: &culprit_protocol::collector_fleet::IntervalDiscoveryRequest,
        admitted: &FleetSourceAdmission<'_>,
    ) -> FleetMetadataResult<culprit_protocol::collector_fleet::IntervalDiscoveryPage> {
        self.read_history(name, request, Some(admitted)).await
    }
    pub(crate) async fn read_definitions_admitted(
        &self,
        name: &str,
        request: &culprit_protocol::query_definitions::hydration::BodyRequest,
        admitted: &FleetSourceAdmission<'_>,
    ) -> FleetMetadataResult<culprit_protocol::query_definitions::hydration::BodyBatch> {
        self.read_history(name, request, Some(admitted)).await
    }
    async fn settle_collection(&self, admission: &RouteAdmission<'_>) -> Result<()> {
        // Returning with admission open means the controller either never started native work or confirmed closure.
        // Dropped callers and uncertain native shutdown poison this same controller semaphore and retain disk debt.
        if !admission.gate.is_closed() {
            admission.journal.confirmed_quiet().await?;
        }
        Ok(())
    }
    pub async fn collect_once<'a>(
        &self,
        connection: impl Into<CollectFrom<'a>>,
        request: CollectionRequest,
        output: &Path,
        cancellation: &CancellationToken,
    ) -> Result<CollectionManifest> {
        request.validate()?;
        if request.collection() == culprit_core::telemetry::TelemetryCollection::CollectorConnections {
            return Err(CollectionStop::InvalidPage.error());
        }
        if request.selection.requires_authenticated_parent() {
            // Retained parents require the outbox/recovery owner before route lookup or native admission.
            return Err(CollectionStop::InvalidPage.error());
        }
        let connections = self.connections();
        let connection: CollectFrom<'_> = connection.into();
        let route = connection.route(&connections)?;
        let admission = connections.acquire_saved_source(&route, false).await?;
        let identity = culprit_admission::observation_identity()?;
        let source = AuthenticatedSource {
            workspace: self,
            admission: &admission.journal,
            observation_id: &identity.observation_id,
            sessions: Mutex::default(),
            selection: SourceSelection::Ordinary { admitted: None },
            route: &route,
        };
        let result =
            capture::collect(&admission.gate, &source, request, output, identity.clone(), cancellation, None).await;
        self.settle_collection(&admission).await?;
        result
    }
    pub async fn collect_into_outbox<'a>(
        &self,
        connection: impl Into<CollectFrom<'a>>,
        request: CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CancellationToken,
    ) -> Result<CollectionManifest> {
        self.collect_into_outbox_with_admission(connection.into(), request, outbox, cancellation, None).await.result
    }
    pub(crate) async fn collect_into_outbox_admitted(
        &self,
        name: &str,
        request: CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CancellationToken,
        admitted: &FleetSourceAdmission<'_>,
    ) -> FleetCaptureOutcome<BuiltinCaptureFiles> {
        self.collect_into_outbox_with_admission(name.into(), request, outbox, cancellation, Some(admitted)).await
    }
    async fn collect_into_outbox_with_admission(
        &self,
        connection: CollectFrom<'_>,
        request: CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CancellationToken,
        admitted: Option<&FleetSourceAdmission<'_>>,
    ) -> FleetCaptureOutcome<BuiltinCaptureFiles> {
        use culprit_protocol::SourceWorkState;
        let mut source_work = SourceWorkState::NotStarted;
        let mut attempt = None;
        let mut diagnostic = None;
        let result = async {
            request.validate()?;
            if request.collection() == culprit_core::telemetry::TelemetryCollection::CollectorConnections {
                return Err(CollectionStop::InvalidPage.error());
            }
            let route = connection.route(&self.connections())?;
            if let Some(profile) = admitted.and_then(|value| value.profile.as_ref()) {
                if admitted.is_some_and(|value| value.investigation.is_some()) {
                    return Err(CollectionStop::InvalidPage.error());
                }
                self.connections().profile_registration_in(&route.name, &request, profile, self.roster())?;
            }
            let investigation = admitted
                .and_then(|admitted| admitted.investigation.as_ref())
                .map(DiagnosticInvestigationLineage::from_intent)
                .transpose()?;
            if investigation.as_ref().is_some_and(|owner| !owner.matches_request(&request)) {
                return Err(CollectionStop::InvalidPage.error());
            }
            if admitted
                .and_then(|source| source.route_revision.as_deref())
                .is_some_and(|expected| expected != route.revision)
            {
                return Err(CollectionStop::SourceChanged.error());
            }
            if let Some(focus) = request.selection.focus() {
                let (source, row) = outbox.diagnostic_evidence_for_saved(&focus.parent, &route.stored.id).await?;
                let TelemetryRecord::Activity(original) = &row.record else {
                    return Err(CollectionStop::InvalidPage.error());
                };
                if !focus.matches_parent(&source, original, &focus.parent) {
                    return Err(CollectionStop::InvalidPage.error());
                }
            }
            if let Some(intent) = admitted.and_then(|admitted| admitted.investigation.as_ref())
                && let Some(owner) = &intent.shared_owner
            {
                let (source, row) = outbox.diagnostic_evidence_for_saved(owner, &route.stored.id).await?;
                if !intent.matches_shared_owner(&source, &row) {
                    return Err(CollectionStop::InvalidPage.error());
                }
            }
            if admitted.is_none() {
                // A fleet does this for all its connections. A single capture may find what an earlier one left.
                culprit_native_collector::collector::fleet::settle_outbox(self, outbox).await?;
            }
            let connections = self.connections();
            let admission = connections.acquire_saved_source(&route, admitted.is_some()).await?;
            connections.require_current_route(&route)?;
            let purpose = admitted.filter(|_| !request.collection().is_local_output()).and_then(|admission| {
                match admission.investigation {
                    Some(_) => Some(AttemptPurpose::Investigation),
                    None => (!request.selection.requires_authenticated_parent()).then_some(AttemptPurpose::Baseline),
                }
            });
            let binding = culprit_native_collector::collector::outbox::CaptureRoute {
                id: &route.stored.id,
                generation: &route.stored.generation,
            };
            let mut lease = if let Some(purpose) = purpose {
                let engine = route.stored.engine.clone();
                outbox
                    .reserve_saved_connection(&route.name, &request, binding, &route.revision, engine, purpose)
                    .await?
            } else {
                outbox.reserve_saved(&route.name, &request, binding).await?
            };
            let directory = lease.directory().to_owned();
            let identity = lease.identity().clone();
            attempt = Some(DiagnosticAttemptReceipt { capture: identity.clone(), manifest_sha256: None });
            let source = AuthenticatedSource {
                workspace: self,
                admission: &admission.journal,
                observation_id: &identity.observation_id,
                sessions: Mutex::default(),
                selection: SourceSelection::Ordinary { admitted },
                route: &route,
            };
            let capture_started = std::time::Instant::now();
            let result = capture::collect_diagnosed(
                &admission.gate,
                &source,
                request,
                &directory,
                identity.clone(),
                cancellation,
                Some(&mut lease),
            )
            .await;
            // Observe settlement while this same durable source owner is still held. A new workspace's open gate
            // cannot prove an older journal debt quiet, and another operation cannot race this receipt.
            source_work = if admission.gate.is_closed() { SourceWorkState::Unconfirmed } else { lease.source_work() };
            let settlement = self.settle_collection(&admission).await;
            // A collector that wasn't ready in time, or that lost its permission just before, has sent nothing. What it
            // prepared is given back: it's no evidence of anything, and nobody has to wait for it.
            if let Some(error) = admitted.and_then(|admitted| admitted.unsent(&result, source_work)) {
                lease.withdraw().await?;
                (source_work, attempt) = (SourceWorkState::NotStarted, None);
                settlement?;
                return Err(error);
            }
            let outcome = match &result {
                Ok(_) => CollectorCaptureOutcome::Returned,
                Err(error) => CollectorCaptureOutcome::Failed { code: error.code },
            };
            let authority = crate::connection::CaptureRoutePublication::new(self.connections().durable_routes(), route);
            let finished =
                lease.finish_observed_in(outcome, capture_started.elapsed().as_secs_f64() * 1000.0, authority).await;
            // Even failed collection/storage leaves an allocated identity. Only the exact existing manifest can
            // add its digest; an invalid artifact must not erase that identity or native shutdown uncertainty.
            match outbox.attempt_receipt(&identity, investigation.as_ref()).await {
                // The archive has already taken this failed read, with its record.
                Err(error)
                    if error.detail == Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::MissingCapture)) => {}
                receipt => attempt = Some(receipt?),
            }
            settlement?;
            finished?;
            result.map(|capture| {
                diagnostic = capture.diagnostic;
                capture.manifest
            })
        }
        .await;
        FleetCaptureOutcome { result, diagnostic, source_work, attempt }
    }
}
