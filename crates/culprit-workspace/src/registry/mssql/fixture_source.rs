//! Open the production SQL Server binding on a fixture's already-owned connection pool.

use super::MssqlBinding;
use crate::{TelemetryProvider, TelemetryRequest};
use culprit_core::telemetry::*;
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql_provider::native_test_support::SourceEndpoint;
use culprit_native_collector::collector::capture::{CaptureAdmission, SourceFactory};
use culprit_protocol::{CollectionBudget, CollectionSubject};
use std::sync::Arc;

pub(crate) struct FixtureSource(MssqlBinding);

impl FixtureSource {
    pub(crate) fn new(endpoint: &SourceEndpoint) -> Self {
        Self(MssqlBinding(endpoint.provider()))
    }

    pub(crate) fn open(&self, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        self.0.telemetry_source(TelemetryRequest::Ordinary(request))
    }
}

pub(crate) fn capture_request(subject: CollectionSubject, selection: CollectionSelection) -> Result<CollectionRequest> {
    let mut request = CollectionRequest { subject, selection, budget: CollectionBudget::default() };
    let recipes = super::recipes::declarations();
    let recipe =
        recipes.iter().find(|recipe| recipe.accepts(&request)).ok_or_else(|| CollectionStop::InvalidPage.error())?;
    request.budget = request.budget.intersection(&recipe.budget);
    Ok(request)
}

#[async_trait::async_trait]
impl SourceFactory<BuiltinCaptureFiles> for FixtureSource {
    fn capture_admission(&self) -> Arc<dyn CaptureAdmission<BuiltinCaptureFiles>> {
        crate::capture_fixture_roster()
    }

    async fn open(&self, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        FixtureSource::open(self, request)
    }
}
