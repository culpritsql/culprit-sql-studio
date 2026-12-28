//! Background execution is an adapter over the existing workspace lifecycle, never a second provider stack.

use crate::Workspace;
use culprit_core::telemetry::BuiltinCaptureFiles;
use culprit_core::telemetry::*;
use culprit_model::error::{Error, Result};
use culprit_native_collector::collector::fleet::{
    FleetBackend, FleetCaptureOutcome, FleetMetadataFailure, FleetMetadataResult, FleetSourceAdmission, UnsettledReads,
};
use culprit_native_collector::collector::{
    capture::CaptureAdmission,
    native_capture::DeclaredCaptures,
    outbox::{Outbox, UnsettledCapture},
};
use culprit_protocol::{
    SourceWorkState,
    collector_fleet::{IntervalDiscoveryPage, IntervalDiscoveryRequest},
    recipes::{Asks, Trigger, recipe_catalog_is_valid},
};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

impl Workspace {
    pub(crate) fn capture_admission(&self) -> Arc<dyn CaptureAdmission<BuiltinCaptureFiles>> {
        Arc::new(DeclaredCaptures::new(self.shared_roster()))
    }

    /// Validate connection existence, roster admission, installed driver, its declared reads, and `(engine, auth)`
    /// compatibility before resolving any background source credential profile.
    pub(crate) fn validate_target_route(&self, connection: &str) -> Result<crate::store::StoredConnection> {
        let stored = self.store.get_declared(connection)?;
        let engine = self.roster.require(&stored.engine)?;
        let connections = self.connections();
        if !recipe_catalog_is_valid(connections.registration_in(engine)?.telemetry_recipes()) {
            return Err(Error::invalid(culprit_model::t!("collector.source.invalid_reads")));
        }
        connections.validate_supported_auth(engine, &stored.auth)?;
        Ok(stored)
    }
}

#[async_trait::async_trait]
impl FleetBackend<BuiltinCaptureFiles> for Workspace {
    fn route_revision(&self, connection: &str) -> Result<Option<String>> {
        self.connections().route_revision(connection).map(Some)
    }
    fn saved_connection(&self, connection: &str) -> Result<Option<String>> {
        Ok(Some(self.store.get(connection)?.id))
    }
    fn telemetry_recipes(&self, connection: &str) -> Result<Vec<RecipeDescriptor>> {
        self.connections().telemetry_recipes(connection)
    }
    fn asks(&self, connection: &str, trigger: Trigger) -> Result<Asks> {
        Ok(self.connections().questions(connection)?.of(trigger))
    }
    fn qualification_component(&self, connection: &str) -> Result<Option<culprit_model::ComponentVersion>> {
        self.connections().qualification_component(connection)
    }
    fn verify_builtin_safety(
        &self,
        connection: &str,
        policy: &culprit_core::telemetry::BuiltinRecipeSafety,
    ) -> Result<bool> {
        self.connections().verify_builtin_safety(connection, policy)
    }
    fn verify_cost(
        &self,
        connection: &str,
        receipt: &RecipeCostReceipt,
        source: &CollectionDescription,
        record: &ExportedRecord,
    ) -> Result<bool> {
        self.connections().verify_telemetry_cost(connection, receipt, source, record)
    }
    fn validate_target(&self, connection: &str) -> Result<()> {
        let stored = self.validate_target_route(connection)?;
        let unattended = match stored.auth.as_str() {
            "password" => stored.password_env.is_some(),
            "none" => true,
            _ => self.tokens_for(connection).is_some_and(|provider| provider.auth_kind() == stored.auth),
        };
        if !unattended {
            return Err(Error::invalid(culprit_model::t!("fleet.unattended_auth")));
        }
        Ok(())
    }
    async fn discover(
        &self,
        connection: &str,
        request: &IntervalDiscoveryRequest,
        admission: FleetSourceAdmission<'_>,
    ) -> FleetMetadataResult<IntervalDiscoveryPage> {
        self.validate_target(connection).map_err(FleetMetadataFailure::not_started)?;
        let connections = self.connections();
        let selected = connections.select(connection).map_err(FleetMetadataFailure::not_started)?;
        self.discover_intervals_admitted(&selected, request, &admission).await
    }
    async fn definitions(
        &self,
        connection: &str,
        request: &culprit_protocol::query_definitions::hydration::BodyRequest,
        admission: FleetSourceAdmission<'_>,
    ) -> FleetMetadataResult<culprit_protocol::query_definitions::hydration::BodyBatch> {
        self.validate_target(connection).map_err(FleetMetadataFailure::not_started)?;
        let connections = self.connections();
        let selected = connections.select(connection).map_err(FleetMetadataFailure::not_started)?;
        self.read_definitions_admitted(&selected, request, &admission).await
    }
    async fn unsettled_reads(&self, captures: &[UnsettledCapture]) -> Result<UnsettledReads> {
        self.unsettled_reads_of(captures).await
    }
    async fn check_lost_read(&self, observation_id: &str) -> culprit_protocol::lost_read::ReadEnd {
        self.ask_about_lost_read(observation_id).await
    }
    async fn end_lost_read(
        &self,
        observation_id: &str,
        sessions: &culprit_protocol::lost_read::RecordedSessions,
    ) -> bool {
        self.lost_read_ended_by_time(observation_id, sessions).await.unwrap_or(false)
    }
    async fn capture(
        &self,
        connection: &str,
        request: CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CancellationToken,
        admission: FleetSourceAdmission<'_>,
    ) -> FleetCaptureOutcome<BuiltinCaptureFiles> {
        let connections = self.connections();
        let selected = match self.validate_target(connection).and_then(|()| connections.select(connection)) {
            Ok(selected) => selected,
            Err(error) => {
                return FleetCaptureOutcome {
                    result: Err(error),
                    diagnostic: None,
                    source_work: SourceWorkState::NotStarted,
                    attempt: None,
                };
            }
        };
        self.collect_into_outbox_admitted(&selected, request, outbox, cancellation, &admission).await
    }
}
