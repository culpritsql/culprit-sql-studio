//! The collector service reads and settles its sources through this workspace.

use crate::{
    BlockingPool, ChecksSynthesizer, ProviderRegistration, Workspace,
    connection::{CaptureRoutePublication, native_revision_for},
    qualification_bindings::QualificationBindings,
    store::StoredConnection,
};
use culprit_auth::{CredentialProfileRegistry, DatabaseTokenProvider};
use culprit_core::{
    retained_synthesis::checks_synthesis::BUILTIN_RULES_VERSION,
    telemetry::{BuiltinRecipeSafety, RecipeCostReceipt, RecipeDescriptor, RecipeSelector},
};
use culprit_evidence::delivery::object_store::provider::RecoveryProvider;
use culprit_model::{AuthKind, EngineId, Result, Roster, error_detail::CollectionStop, i18n::Message};
use culprit_native_collector::{
    collector::{
        outbox::{CompletedCaptureBudget, IssuedQualification, OutboxDelivery},
        synthesis::Synthesizer,
    },
    collector_service::{EnrollableSource, SavedSource, SourceHost, SourceProvider, SourcePublication, SourceWorkers},
};
use std::{future::Future, path::Path, sync::Arc};
use tokio_util::sync::CancellationToken;

pub type CollectorRuntime = culprit_native_collector::collector_service::CollectorRuntime<Workspace>;

pub struct SelectedSource(crate::connection::SavedRoute);

impl SourceProvider for ProviderRegistration {
    fn engine(&self) -> &EngineId {
        self.engine()
    }
}

impl SourceWorkers for BlockingPool {
    fn run<T, W>(&self, work: W) -> impl Future<Output = Result<T>> + Send
    where
        T: Send + 'static,
        W: FnOnce() -> Result<T> + Send + 'static,
    {
        self.run(work)
    }
}

impl SourcePublication for CaptureRoutePublication {
    fn recheck(&self) -> Result<()> {
        self.recheck()
    }
}

struct Declaration<'a> {
    connection: String,
    registration: ProviderRegistration,
    approvals: &'a QualificationBindings,
    route: Option<Route>,
}

struct Route {
    /// Changes when the row or its approvals change.
    revision: String,
    /// Changes with the row alone. Approvals name it.
    saved: String,
}

impl EnrollableSource for Declaration<'_> {
    fn revision(&self) -> Option<&str> {
        self.route.as_ref().map(|route| route.revision.as_str())
    }

    fn recipes(&self) -> &[RecipeDescriptor] {
        self.registration.telemetry_recipes()
    }

    fn supports_profile(&self, selector: &RecipeSelector) -> bool {
        self.registration.supports_profile_source(selector)
    }

    fn verify_builtin_safety(&self, policy: &BuiltinRecipeSafety) -> Result<bool> {
        self.registration.verify_builtin_safety(policy)
    }

    fn approval(&self, receipt: &RecipeCostReceipt) -> Result<Option<IssuedQualification>> {
        match &self.route {
            Some(route) if self.registration.qualification_component() == Some(&receipt.component) => {
                self.approvals.profile_binding(&self.connection, &route.saved, receipt)
            }
            _ => Ok(None),
        }
    }

    fn only_in_its_log(&self) -> Option<Message> {
        culprit_core::own_policies(self.registration.engine()).only_in_its_log.map(|says| says())
    }
}

impl Workspace {
    fn declaration(
        &self,
        connection: &str,
        stored: &StoredConnection,
        route: Option<Route>,
    ) -> Result<Box<dyn EnrollableSource + '_>> {
        Ok(Box::new(Declaration {
            connection: connection.into(),
            registration: self.connections().connection_registration_at(connection, stored)?,
            approvals: &self.qualification_bindings,
            route,
        }))
    }
}

impl SourceHost for Workspace {
    type Provider = ProviderRegistration;
    type Selected<'a> = SelectedSource;
    type Publication = CaptureRoutePublication;
    type Workers = BlockingPool;

    fn open(path: &Path, roster: Arc<Roster>, providers: Vec<(EngineId, ProviderRegistration)>) -> Self {
        let mut workspace = Workspace::open_in(path, roster);
        workspace.providers = providers;
        workspace
    }

    fn credential_profiles() -> CredentialProfileRegistry {
        crate::credentials::collector_profile_registry()
    }

    fn recovery_providers() -> Vec<Arc<dyn RecoveryProvider>> {
        vec![
            #[cfg(feature = "recovery-azure")]
            Arc::new(culprit_blob_azure::WRITE),
            #[cfg(feature = "recovery-s3")]
            Arc::new(culprit_blob_s3::WRITE),
        ]
    }

    fn roster(&self) -> &Arc<Roster> {
        &self.roster
    }

    fn synthesizer(&self) -> Result<Arc<dyn Synthesizer>> {
        Ok(Arc::new(ChecksSynthesizer::new_in(
            Arc::new(culprit_core::analysis::pipeline_in(&self.extra_checks, &self.roster)),
            BUILTIN_RULES_VERSION,
            self.roster.clone(),
        )?))
    }

    fn require_saved(&self, connection: &str) -> Result<()> {
        self.store.get(connection).map(|_| ())
    }

    fn checked_auth(&self, connection: &str) -> Result<AuthKind> {
        self.validate_target_route(connection).map(|stored| stored.auth)
    }

    fn bind_tokens(&mut self, connection: &str, tokens: Arc<dyn DatabaseTokenProvider>) -> Result<()> {
        self.bind_connection_tokens(connection, tokens)
    }

    fn select<'a>(&'a self, connection: &'a str) -> Result<SelectedSource> {
        Ok(SelectedSource(self.connections().select(connection)?.route()?))
    }

    fn declared(&self, connection: &str) -> Result<Box<dyn EnrollableSource + '_>> {
        self.declaration(connection, &self.store.get_declared(connection)?, None)
    }

    fn enrollable(&self, selected: &SelectedSource) -> Result<Box<dyn EnrollableSource + '_>> {
        let route = &selected.0;
        let saved = native_revision_for(&route.stored)?;
        self.declaration(&route.name, &route.stored, Some(Route { revision: route.revision.clone(), saved }))
    }

    fn saved_source(&self, selected: &SelectedSource) -> Result<SavedSource> {
        let route = &selected.0;
        Ok(SavedSource {
            id: route.stored.id.clone(),
            generation: route.stored.generation.clone(),
            engine: route.stored.engine.clone(),
            revision: route.revision.clone(),
        })
    }

    fn publication(&self, connection: &str, route: &SavedSource) -> Result<CaptureRoutePublication> {
        let connections = self.connections();
        let current =
            connections.route_by_id(&route.id)?.ok_or_else(|| CollectionStop::SourceChanged.error())?.for_collection();
        if current.name != connection
            || current.stored.id != route.id
            || current.stored.generation != route.generation
            || current.revision != route.revision
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(CaptureRoutePublication::new(connections.durable_routes(), current))
    }

    fn workers(&self) -> &BlockingPool {
        self.blocking()
    }

    fn restore_approvals(
        &self,
        captures: &OutboxDelivery,
        budget: CompletedCaptureBudget,
        cancellation: &CancellationToken,
    ) -> impl Future<Output = Result<()>> + Send {
        self.restore_qualifications(captures, budget, cancellation)
    }
}

#[cfg(all(test, feature = "store-adx", feature = "recovery-azure", feature = "auth-azure"))]
mod tests;
