//! Open the production SQL Server binding on a fixture's already-owned connection pool.

use super::MssqlBinding;
use crate::{SourceProfileAdmission, TelemetryProvider, TelemetryRequest};
use culprit_core::telemetry::*;
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_model::plan::digest;
use culprit_mssql_provider::native_test_support::SourceEndpoint;
use culprit_native_collector::collector::capture::{CaptureAdmission, SourceFactory};
use culprit_protocol::{CollectionBudget, CollectionSubject};
use std::sync::Arc;

pub(crate) struct FixtureSource {
    binding: MssqlBinding,
    case: Option<DiagnosticScope>,
}

impl FixtureSource {
    pub(crate) fn new(endpoint: &SourceEndpoint) -> Self {
        Self { binding: MssqlBinding(endpoint.provider()), case: None }
    }

    /// Asks about this case with the approval that the collector asks with. Only then does a question keep its session after
    /// a statement that ran into its time limit.
    pub(crate) fn about(endpoint: &SourceEndpoint, case: &DiagnosticEpisode) -> Self {
        Self { case: Some(case.scope.clone()), ..Self::new(endpoint) }
    }

    pub(crate) fn open(&self, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        let Some(case) = &self.case else {
            return self.binding.telemetry_source(TelemetryRequest::Ordinary(request));
        };
        let recipes = super::recipes::declarations();
        let recipe = recipes.iter().find(|recipe| recipe.accepts(request)).ok_or_else(invalid_page)?;
        let RecipeAdmission::BuiltinSafety(policy) = &recipe.admission else { return Err(invalid_page()) };
        let profile = SourceProfileAdmission::for_builtin(
            digest(b"fixture-source"),
            *policy.clone(),
            Some(RecipeCostScope::from_diagnostic(case, &recipe.selector)),
            request.budget.clone(),
            || true,
        )?;
        self.binding.telemetry_source(TelemetryRequest::Profiled { request, profile: &profile })
    }
}

fn invalid_page() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

pub(crate) fn capture_request(subject: CollectionSubject, selection: CollectionSelection) -> Result<CollectionRequest> {
    let mut request = CollectionRequest { subject, selection, budget: CollectionBudget::default() };
    let recipes = super::recipes::declarations();
    let recipe = recipes.iter().find(|recipe| recipe.accepts(&request)).ok_or_else(invalid_page)?;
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
