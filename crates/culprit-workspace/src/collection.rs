//! Workspace authentication composes with the source-independent capture controller.
use culprit_core::telemetry::BuiltinCaptureFiles;
use culprit_core::telemetry::{RecipeExecutionAdmission, SourceProfileAdmission};
mod overhead;
mod qualification;
pub use overhead::inspect_source_overhead;
#[cfg(test)]
mod tests;
use crate::Workspace;
use culprit_admission::SourceAdmission;
use culprit_collector_host::capture;
use culprit_collector_host::capture::SourceFactory;
use culprit_collector_host::fleet::FleetCaptureOutcome;
use culprit_collector_host::fleet::FleetSourceAdmission;
use culprit_collector_host::outbox::Outbox;
use culprit_core::{
    Result,
    telemetry::{
        CollectionManifest, CollectionRequest, CollectionStop, DiagnosticAttemptReceipt,
        DiagnosticInvestigationLineage, TelemetryRecord, TelemetrySource,
    },
};
use culprit_read::cancellation::CollectionCancellation;
use std::path::Path;

struct AuthenticatedSource<'a> {
    workspace: &'a Workspace,
    name: &'a str,
    admission: &'a SourceAdmission,
    observation_id: &'a str,
    selection: SourceSelection<'a>,
    configured_route: Option<&'a crate::connection::SavedRoute>,
}
enum SourceSelection<'a> {
    Ordinary { admitted: Option<&'a FleetSourceAdmission> },
    Qualification { route: &'a crate::connection::SavedRoute, registration: &'a crate::ProviderRegistration },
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
        if let Some(route) = self.configured_route {
            self.workspace.connection_service().require_current_route(route)?;
        }
        Ok(())
    }

    async fn open(&self, request: &CollectionRequest) -> Result<Box<dyn TelemetrySource>> {
        let admitted = self.selection.admission();
        if let Some(admitted) = admitted {
            admitted.window.check_start()?;
        }
        self.admission
            .started(
                self.observation_id.to_owned(),
                culprit_core::telemetry::SourceAdmissionRoute::SavedConnection { name: self.name.to_owned() },
            )
            .await?;
        let connections = self.workspace.connection_service();
        if let Some(route) = self.configured_route {
            connections.require_current_route(route)?;
        }
        let profile_registration = admitted
            .and_then(|value| value.profile.as_ref())
            .map(|profile| connections.profile_registration_in(self.name, request, profile, self.workspace.roster()))
            .transpose()?;
        let builtin = if let Some(intent) = admitted.and_then(|admitted| admitted.investigation.as_ref()) {
            if let RecipeExecutionAdmission::BuiltinSafety { policy, scope, .. } = &intent.qualification {
                if !DiagnosticInvestigationLineage::from_intent(intent)?.matches_request(request) {
                    return Err(CollectionStop::SourceChanged.error());
                }
                let captured;
                let route = match self.configured_route {
                    Some(route) => route,
                    None => {
                        captured = connections.saved_route(self.name)?;
                        &captured
                    }
                };
                if !connections
                    .connection_registration_at_in(self.name, &route.stored, Some(self.workspace.roster()))?
                    .verify_builtin_safety(policy)?
                {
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
            SourceSelection::Qualification { route, registration } => {
                return connections
                    .qualification_source_at_route(route, registration, request, self.workspace.roster())
                    .await;
            }
            SourceSelection::Ordinary { admitted: Some(admitted) } => {
                if let Some(route) = self.configured_route {
                    connections.provider_admitted_on(route, admitted, self.workspace.roster()).await?
                } else {
                    connections.provider_admitted_in(self.name, admitted, self.workspace.roster()).await?
                }
            }
            SourceSelection::Ordinary { admitted: None } => {
                let provider = if let Some(route) = self.configured_route {
                    connections.provider_at_route_in(route, self.workspace.roster()).await?
                } else {
                    connections.provider_in(self.name, self.workspace.roster()).await?
                };
                std::sync::Arc::from(provider)
            }
        };
        if let Some(admitted) = admitted {
            admitted.window.check_start()?;
        }
        if let Some(route) = self.configured_route {
            connections.require_current_route(route)?;
        }
        if let (Some(registration), Some(profile)) =
            (profile_registration, admitted.and_then(|value| value.profile.as_ref()))
        {
            let bound = connections.bound_profile_in(self.name, request, profile, self.workspace.roster())?;
            registration.profile_source(provider.as_ref(), request, &bound)
        } else if let Some(profile) = builtin {
            provider.telemetry()?.telemetry_source_for_safety(request, &profile)
        } else {
            provider.telemetry()?.telemetry_source(request)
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
        let observed = self.connection_service().observed_provider_in(name, self.roster()).await?;
        let result = match observed.provider().telemetry() {
            Ok(telemetry) => telemetry.telemetry_resources(request).await,
            Err(error) => Err(error),
        }
        .and_then(|resources| {
            request.validate_result(&resources)?;
            if resources.iter().any(|resource| resource.identity.engine != observed.provider().engine().id()) {
                return Err(culprit_core::telemetry::CollectionStop::InvalidPage.error());
            }
            Ok(resources)
        });
        observed.finish(result).await
    }

    pub async fn discover_intervals(
        &self,
        name: &str,
        request: &culprit_core::telemetry::IntervalDiscoveryRequest,
    ) -> Result<culprit_core::telemetry::IntervalDiscoveryPage> {
        self.discover_intervals_with_admission(name, request, None).await
    }
    pub(crate) async fn discover_intervals_admitted(
        &self,
        name: &str,
        request: &culprit_core::telemetry::IntervalDiscoveryRequest,
        admitted: &FleetSourceAdmission,
    ) -> Result<culprit_core::telemetry::IntervalDiscoveryPage> {
        self.discover_intervals_with_admission(name, request, Some(admitted)).await
    }
    async fn discover_intervals_with_admission(
        &self,
        name: &str,
        request: &culprit_core::telemetry::IntervalDiscoveryRequest,
        admitted: Option<&FleetSourceAdmission>,
    ) -> Result<culprit_core::telemetry::IntervalDiscoveryPage> {
        request.validate()?;
        let connections = self.connection_service();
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
                            .unwrap_or_else(|_| Err(culprit_core::limits::timeout_error()))
                    }
                },
                None => telemetry.telemetry_intervals(request).await,
            },
        }
        .and_then(|page| {
            if page.matches_request(request) {
                Ok(page)
            } else {
                Err(culprit_core::telemetry::CollectionStop::InvalidPage.error())
            }
        });
        observed.finish(result).await
    }
    async fn settle_collection(&self, admission: &SourceAdmission) -> Result<()> {
        // Returning with admission open means the controller either never started native work or confirmed closure.
        // Dropped callers and uncertain native shutdown poison this same controller semaphore and retain disk debt.
        if !self.source_gate.is_closed() {
            admission.confirmed_quiet().await?;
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
        self.connection(name)?;
        let admission = SourceAdmission::acquire(self.collection_admission_path()).await?;
        let identity = culprit_admission::observation_identity()?;
        let source = AuthenticatedSource {
            workspace: self,
            name,
            admission: &admission,
            observation_id: &identity.observation_id,
            selection: SourceSelection::Ordinary { admitted: None },
            configured_route: None,
        };
        let result =
            capture::collect(&self.source_gate, &source, request, output, identity.clone(), cancellation, None).await;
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
                source_work: culprit_core::telemetry::SourceWorkState::NotStarted,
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
        use culprit_core::telemetry::SourceWorkState;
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
                self.connection_service().profile_registration_in(name, &request, profile, self.roster())?;
            }
            let investigation = admitted
                .and_then(|admitted| admitted.investigation.as_ref())
                .map(DiagnosticInvestigationLineage::from_intent)
                .transpose()?;
            if investigation.as_ref().is_some_and(|owner| !owner.matches_request(&request)) {
                return Err(CollectionStop::InvalidPage.error());
            }
            let route = self.connection_service().saved_route(name)?.for_collection();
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
            let admission = SourceAdmission::acquire(self.collection_admission_path()).await?;
            self.connection_service().require_current_route(&route)?;
            let observe_connection = admitted.is_some_and(|admission| admission.investigation.is_none())
                && !request.collection().is_local_output()
                && !request.selection.requires_authenticated_parent();
            let binding = culprit_collector_host::outbox::CaptureRoute {
                id: &route.stored.id,
                generation: &route.stored.generation,
            };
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
                name,
                admission: &admission,
                observation_id: &identity.observation_id,
                selection: SourceSelection::Ordinary { admitted },
                configured_route: Some(&route),
            };
            let capture_started = std::time::Instant::now();
            let result = capture::collect_diagnosed(
                &self.source_gate,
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
                if self.source_gate.is_closed() { SourceWorkState::Unconfirmed } else { SourceWorkState::Quiescent };
            let settlement = self.settle_collection(&admission).await;
            let outcome = match &result {
                Ok(_) => culprit_core::telemetry::CollectorCaptureOutcome::Returned,
                Err(error) => culprit_core::telemetry::CollectorCaptureOutcome::Failed { code: error.code },
            };
            let authority =
                crate::connection::CaptureRoutePublication::new(self.connection_service().durable_routes(), route);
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
