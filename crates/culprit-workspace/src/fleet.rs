//! Background execution is an adapter over the existing workspace lifecycle, never a second provider stack.
use crate::Workspace;
use culprit_collector_host::fleet::FleetBackend;
use culprit_collector_host::fleet::FleetCaptureOutcome;
use culprit_collector_host::fleet::FleetSourceAdmission;
use culprit_collector_host::outbox::Outbox;
use culprit_core::telemetry::BuiltinCaptureFiles;
use culprit_core::{Error, Result, telemetry::*};
use culprit_read::cancellation::CollectionCancellation;

impl Workspace {
    /// Validate connection existence, roster admission, installed driver, and `(engine, auth)` compatibility
    /// before resolving any background source credential profile.
    pub(crate) fn validate_target_route(&self, connection: &str) -> Result<crate::store::StoredConnection> {
        let stored = self.store.get(connection)?;
        let engine = self.roster.require(&stored.engine)?;
        let connections = self.connection_service();
        connections.registration_in(engine)?;
        connections.validate_supported_auth(engine, &stored.auth)?;
        Ok(stored)
    }
}

#[async_trait::async_trait]
impl FleetBackend<BuiltinCaptureFiles> for Workspace {
    fn route_revision(&self, connection: &str) -> Result<Option<String>> {
        self.connection_service().route_revision(connection).map(Some)
    }
    fn telemetry_recipes(&self, connection: &str) -> Result<Vec<RecipeDescriptor>> {
        Workspace::telemetry_recipes(self, connection)
    }
    fn qualification_component(&self, connection: &str) -> Result<Option<culprit_core::ComponentVersion>> {
        self.telemetry_qualification_component(connection)
    }
    fn verify_builtin_safety(
        &self,
        connection: &str,
        policy: &culprit_core::telemetry::BuiltinRecipeSafety,
    ) -> Result<bool> {
        self.connection_service().verify_builtin_safety(connection, policy)
    }
    fn verify_cost(
        &self,
        connection: &str,
        receipt: &RecipeCostReceipt,
        source: &CollectionDescription,
        record: &ExportedRecord,
    ) -> Result<bool> {
        self.verify_telemetry_cost(connection, receipt, source, record)
    }
    fn validate_target(&self, connection: &str) -> Result<()> {
        let stored = self.validate_target_route(connection)?;
        let unattended = match stored.auth.as_str() {
            "password" => stored.password_env.is_some(),
            "none" => true,
            _ => self.tokens_for(connection).is_some_and(|provider| provider.auth_kind() == stored.auth),
        };
        if !unattended {
            return Err(Error::invalid(culprit_core::t!("fleet.unattended_auth")));
        }
        Ok(())
    }
    async fn discover(
        &self,
        connection: &str,
        request: &IntervalDiscoveryRequest,
        admission: FleetSourceAdmission,
    ) -> Result<IntervalDiscoveryPage> {
        admission.window.check_start()?;
        self.validate_target(connection)?;
        self.discover_intervals_admitted(connection, request, &admission).await
    }
    async fn capture(
        &self,
        connection: &str,
        request: CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CollectionCancellation,
        admission: FleetSourceAdmission,
    ) -> FleetCaptureOutcome<BuiltinCaptureFiles> {
        let validation = admission.window.check_start().and_then(|()| self.validate_target(connection));
        if let Err(error) = validation {
            return FleetCaptureOutcome {
                result: Err(error),
                diagnostic: None,
                source_work: SourceWorkState::NotStarted,
                attempt: None,
            };
        }
        self.collect_into_outbox_admitted(connection, request, outbox, cancellation, &admission).await
    }
}
