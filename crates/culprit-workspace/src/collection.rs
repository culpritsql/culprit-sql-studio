//! Workspace authentication composes with the source-independent capture controller.
use culprit_core::telemetry::BuiltinCaptureFiles;
use culprit_core::telemetry::{RecipeExecutionAdmission, SourceProfileAdmission};
use culprit_protocol::connection_control::CollectorCaptureOutcome;
mod overhead;
mod qualification;
pub use overhead::inspect_source_overhead;
#[cfg(test)]
mod tests;
use crate::collector::capture;
use crate::collector::capture::SourceFactory;
use crate::collector::fleet::FleetCaptureOutcome;
use crate::collector::fleet::FleetSourceAdmission;
use crate::collector::outbox::Outbox;
use crate::{Workspace, connection::SavedRoute, source_operation::RouteAdmission};
use culprit_admission::SourceAdmission;
use culprit_core::telemetry::{
    CollectionManifest, CollectionRequest, DiagnosticInvestigationLineage, TelemetryRecord, TelemetrySource,
};
use culprit_model::{error::Result, error_detail::CollectionStop};
use culprit_protocol::collector_fleet::DiagnosticAttemptReceipt;
use culprit_read::cancellation::CollectionCancellation;
use std::path::Path;

struct AuthenticatedSource<'a> {
    workspace: &'a Workspace,
    admission: &'a SourceAdmission,
    observation_id: &'a str,
    selection: SourceSelection<'a>,
    route: &'a SavedRoute,
}
enum SourceSelection<'a> {
    Ordinary { admitted: Option<&'a FleetSourceAdmission> },
    Qualification { registration: &'a crate::ProviderRegistration },
}
impl SourceSelection<'_> {
    fn admission(&self) -> Option<&FleetSourceAdmission> {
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

    fn admission_window(&self) -> Option<capture::CollectionAdmissionWindow> {
        self.selection.admission().map(|admitted| admitted.window)
    }
    fn investigation_intent(&self) -> Option<&culprit_core::telemetry::DiagnosticInvestigationIntent> {
        self.selection.admission().and_then(|admitted| admitted.investigation.as_ref())
    }
    fn authorize_observation(&self) -> Result<()> {
        self.workspace.connections().require_current_route(self.route)
    }

    async fn open(&self, request: &CollectionRequest) -> Result<Box<dyn TelemetrySource>> {
        let admitted = self.selection.admission();
        if let Some(admitted) = admitted {
            admitted.window.check_start()?;
        }
        let route = self.route;
        let connections = self.workspace.connections();
        connections.require_current_route(route)?;
        self.admission
            .started(self.observation_id.to_owned(), crate::source_operation::OperationRoute::saved(route).start())
            .await?;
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
        if let Some(admitted) = admitted {
            admitted.window.check_start()?;
        }
        connections.require_current_route(route)?;
        if let (Some(registration), Some(profile)) =
            (profile_registration, admitted.and_then(|value| value.profile.as_ref()))
        {
            let bound = connections.bound_profile_in(&route.name, request, profile, self.workspace.roster())?;
            registration.profile_source(provider.as_ref(), request, &bound)
        } else if let Some(profile) = builtin {
            provider
                .telemetry()?
                .telemetry_source(culprit_core::TelemetryRequest::Profiled { request, profile: &profile })
        } else {
            provider.telemetry()?.telemetry_source(culprit_core::TelemetryRequest::Ordinary(request))
        }
    }
}

impl Workspace {
    pub async fn discover_resources(
        &self,
        name: &str,
        request: &culprit_core::telemetry::ResourceDiscoveryRequest,
    ) -> Result<Vec<culprit_core::telemetry::CollectionResource>> {
        request.budget.validate()?;
        let observed = self.connections().observed_provider_in(name, self.roster()).await?;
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
        self.discover_intervals_with_admission(name, request, None).await
    }
    pub(crate) async fn discover_intervals_admitted(
        &self,
        name: &str,
        request: &culprit_protocol::collector_fleet::IntervalDiscoveryRequest,
        admitted: &FleetSourceAdmission,
    ) -> Result<culprit_protocol::collector_fleet::IntervalDiscoveryPage> {
        self.discover_intervals_with_admission(name, request, Some(admitted)).await
    }
    async fn discover_intervals_with_admission(
        &self,
        name: &str,
        request: &culprit_protocol::collector_fleet::IntervalDiscoveryRequest,
        admitted: Option<&FleetSourceAdmission>,
    ) -> Result<culprit_protocol::collector_fleet::IntervalDiscoveryPage> {
        request.validate()?;
        let connections = self.connections();
        let observed = match admitted {
            Some(admitted) => connections.observed_provider_admitted(name, admitted, self.roster()).await?,
            None => connections.observed_provider_in(name, self.roster()).await?,
        };
        let result = match observed.provider().telemetry() {
            Err(error) => Err(error),
            Ok(telemetry) => match admitted {
                Some(admitted) => match admitted.window.check_start() {
                    Err(error) => Err(error),
                    Ok(()) => {
                        tokio::time::timeout_at(admitted.window.settle_before(), telemetry.telemetry_intervals(request))
                            .await
                            .unwrap_or_else(|_| Err(culprit_model::limits::timeout_error()))
                    }
                },
                None => telemetry.telemetry_intervals(request).await,
            },
        }
        .and_then(|page| {
            if page.matches_request(request) {
                Ok(page)
            } else {
                Err(culprit_model::error_detail::CollectionStop::InvalidPage.error())
            }
        });
        observed.finish(result).await
    }
    async fn settle_collection(&self, admission: &RouteAdmission<'_>) -> Result<()> {
        // Returning with admission open means the controller either never started native work or confirmed closure.
        // Dropped callers and uncertain native shutdown poison this same controller semaphore and retain disk debt.
        if !admission.gate.is_closed() {
            admission.journal.confirmed_quiet().await?;
        }
        Ok(())
    }
    pub async fn collect_once(
        &self,
        name: &str,
        request: CollectionRequest,
        output: &Path,
        cancellation: &CollectionCancellation,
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
        let route = connections.saved_route(name)?.for_collection();
        let admission = connections.acquire_saved_source(&route, false).await?;
        let identity = culprit_admission::observation_identity()?;
        let source = AuthenticatedSource {
            workspace: self,
            admission: &admission.journal,
            observation_id: &identity.observation_id,
            selection: SourceSelection::Ordinary { admitted: None },
            route: &route,
        };
        let result =
            capture::collect(&admission.gate, &source, request, output, identity.clone(), cancellation, None).await;
        self.settle_collection(&admission).await?;
        result
    }
    pub async fn collect_into_outbox(
        &self,
        name: &str,
        request: CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CollectionCancellation,
    ) -> Result<CollectionManifest> {
        self.collect_into_outbox_with_admission(name, request, outbox, cancellation, None).await.result
    }
    pub(crate) async fn collect_into_outbox_admitted(
        &self,
        name: &str,
        request: CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CollectionCancellation,
        admitted: &FleetSourceAdmission,
    ) -> FleetCaptureOutcome<BuiltinCaptureFiles> {
        if let Err(error) = admitted.window.check_start() {
            return FleetCaptureOutcome {
                result: Err(error),
                diagnostic: None,
                source_work: culprit_protocol::SourceWorkState::NotStarted,
                attempt: None,
            };
        }
        self.collect_into_outbox_with_admission(name, request, outbox, cancellation, Some(admitted)).await
    }
    async fn collect_into_outbox_with_admission(
        &self,
        name: &str,
        request: CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CollectionCancellation,
        admitted: Option<&FleetSourceAdmission>,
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
            if let Some(profile) = admitted.and_then(|value| value.profile.as_ref()) {
                if admitted.is_some_and(|value| value.investigation.is_some()) {
                    return Err(CollectionStop::InvalidPage.error());
                }
                self.connections().profile_registration_in(name, &request, profile, self.roster())?;
            }
            let investigation = admitted
                .and_then(|admitted| admitted.investigation.as_ref())
                .map(DiagnosticInvestigationLineage::from_intent)
                .transpose()?;
            if investigation.as_ref().is_some_and(|owner| !owner.matches_request(&request)) {
                return Err(CollectionStop::InvalidPage.error());
            }
            let route = self.connections().saved_route(name)?.for_collection();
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
                && let culprit_core::telemetry::DiagnosticExecutionBinding::Shared { owner } = &intent.execution
            {
                let (source, row) = outbox.diagnostic_evidence_for_saved(owner, &route.stored.id).await?;
                if !intent.matches_shared_owner(&source, &row) {
                    return Err(CollectionStop::InvalidPage.error());
                }
            }
            let connections = self.connections();
            let admission = connections.acquire_saved_source(&route, admitted.is_some()).await?;
            connections.require_current_route(&route)?;
            let observe_connection = admitted.is_some_and(|admission| admission.investigation.is_none())
                && !request.collection().is_local_output()
                && !request.selection.requires_authenticated_parent();
            let binding =
                crate::collector::outbox::CaptureRoute { id: &route.stored.id, generation: &route.stored.generation };
            let mut lease = if observe_connection {
                outbox
                    .reserve_saved_connection(name, &request, binding, &route.revision, route.stored.engine.clone())
                    .await?
            } else {
                outbox.reserve_saved(name, &request, binding).await?
            };
            let directory = lease.directory().to_owned();
            let identity = lease.identity().clone();
            attempt = Some(DiagnosticAttemptReceipt { capture: identity.clone(), manifest_sha256: None });
            let source = AuthenticatedSource {
                workspace: self,
                admission: &admission.journal,
                observation_id: &identity.observation_id,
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
            source_work =
                if admission.gate.is_closed() { SourceWorkState::Unconfirmed } else { SourceWorkState::Quiescent };
            let settlement = self.settle_collection(&admission).await;
            let outcome = match &result {
                Ok(_) => CollectorCaptureOutcome::Returned,
                Err(error) => CollectorCaptureOutcome::Failed { code: error.code },
            };
            let authority = crate::connection::CaptureRoutePublication::new(self.connections().durable_routes(), route);
            let finished =
                lease.finish_observed_in(outcome, capture_started.elapsed().as_secs_f64() * 1000.0, authority).await;
            // Even failed collection/storage leaves an allocated identity. Only the exact existing manifest can
            // add its digest; an invalid artifact must not erase that identity or native shutdown uncertainty.
            attempt = Some(outbox.attempt_receipt(&identity, investigation.as_ref()).await?);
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
