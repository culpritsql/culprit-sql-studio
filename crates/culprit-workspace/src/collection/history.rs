//! Discovery and definition batches share the same saved-route approval and settlement boundary.
use super::{FleetSourceAdmission, Workspace};
use crate::TelemetryProvider;
use culprit_core::telemetry::{CollectionRequest, CollectionSelection};
use culprit_model::{Result, error_detail::CollectionStop};
use culprit_native_collector::collector::capture::time_is_over;
use culprit_native_collector::collector::fleet::{FleetMetadataFailure, FleetMetadataResult};
use culprit_protocol::{
    CollectionBudget, CollectionSubject,
    collector_fleet::{IntervalDiscoveryPage, IntervalDiscoveryRequest},
    query_definitions::hydration::{BodyBatch, BodyRequest},
};
use culprit_read::NativeProfileGuard;

#[async_trait::async_trait]
pub(super) trait HistoryOperation: Sync {
    type Output: Send;
    fn window(&self) -> Result<CollectionRequest>;
    async fn read(&self, source: &dyn TelemetryProvider, profile: Option<NativeProfileGuard>) -> Result<Self::Output>;
}

fn window(from: &str, until: &str, budget: &CollectionBudget) -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::QueryHistory { from: from.to_owned(), until: until.to_owned() },
        budget: budget.clone(),
    }
}

#[async_trait::async_trait]
impl HistoryOperation for IntervalDiscoveryRequest {
    type Output = IntervalDiscoveryPage;
    fn window(&self) -> Result<CollectionRequest> {
        self.validate()?;
        Ok(window(&self.from, &self.until, &self.budget))
    }
    async fn read(&self, source: &dyn TelemetryProvider, profile: Option<NativeProfileGuard>) -> Result<Self::Output> {
        let page = source.telemetry_intervals(self, profile).await?;
        if !page.matches_request(self) {
            return Err(CollectionStop::InvalidPage.error());
        }
        Ok(page)
    }
}

#[async_trait::async_trait]
impl HistoryOperation for BodyRequest {
    type Output = BodyBatch;
    fn window(&self) -> Result<CollectionRequest> {
        self.validate()?;
        Ok(window(&self.interval.from, &self.interval.until, &self.budget))
    }
    async fn read(&self, source: &dyn TelemetryProvider, profile: Option<NativeProfileGuard>) -> Result<Self::Output> {
        let bodies = source.telemetry_definitions(self, profile).await?;
        self.validate_results(&bodies.reads)?;
        Ok(bodies)
    }
}

impl Workspace {
    pub(super) async fn read_history<R: HistoryOperation>(
        &self,
        connection: &crate::SelectedConnection<'_>,
        operation: &R,
        admitted: Option<&FleetSourceAdmission<'_>>,
    ) -> FleetMetadataResult<R::Output> {
        let window = operation.window()?;
        let connections = self.connections();
        let profile = admitted
            .and_then(|admission| admission.profile.as_ref())
            .map(|profile| {
                connections.bound_profile_in(connection.name(), &window, profile, self.roster())?.open_guard(&window)
            })
            .transpose()?;
        if let Some(admitted) = admitted {
            admitted.start.admit(&window.budget).await.map_err(FleetMetadataFailure::not_started)?;
        }
        // Without a password or a free start slot nothing was asked, so the pool of this database owes no rest.
        let route = connection.route().map_err(FleetMetadataFailure::not_started)?;
        let observed = match admitted {
            Some(admitted) => {
                connections
                    .observed_provider_admitted_on(&route.for_collection(), admitted, &window.budget, self.roster())
                    .await
            }
            None => connections.observed_provider_at_route_in(&route, self.roster()).await,
        };
        let observed = observed.map_err(FleetMetadataFailure::not_started)?;
        let result = async {
            let telemetry = observed.provider().telemetry()?;
            if let Some(admitted) = admitted {
                let window = admitted.start.window()?;
                window.check_start()?;
                tokio::select! {
                    biased;
                    result = operation.read(telemetry, profile) => result,
                    () = time_is_over(window.settle_before(), observed.sessions()) => {
                        Err(culprit_model::limits::timeout_error())
                    }
                }
            } else {
                operation.read(telemetry, None).await
            }
        }
        .await;
        observed.finish_settled(result).await?.map_err(FleetMetadataFailure::quiescent)
    }
}
