//! What the tests of this package against a real SQL Server share.
use crate::{Provider, SourceProfileAdmission, TelemetryRequest};
use culprit_core::telemetry::*;
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_model::plan::digest;
use culprit_mssql_provider::native_test_support::SourceEndpoint;
use culprit_native_collector::collector::capture::{CaptureAdmission, SourceFactory};
use culprit_protocol::{CollectionBudget, CollectionSubject};
use std::sync::Arc;

/// The installed adapter on a connection pool that the fixture already owns.
#[derive(Clone)]
pub(crate) struct FixtureSource {
    provider: Arc<dyn Provider>,
    case: Option<DiagnosticScope>,
}

impl FixtureSource {
    pub(crate) fn new(endpoint: &SourceEndpoint) -> Self {
        Self { provider: culprit_provider_roster::mssql::test_support::bind(endpoint.provider()).into(), case: None }
    }

    /// Asks about this case with the approval that the collector asks with. Only then does a question keep its session after
    /// a statement that ran into its time limit.
    pub(crate) fn about(endpoint: &SourceEndpoint, case: &DiagnosticEpisode) -> Self {
        Self { case: Some(case.scope.clone()), ..Self::new(endpoint) }
    }

    pub(crate) fn open(&self, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        let telemetry = self.provider.telemetry()?;
        let Some(case) = &self.case else {
            return telemetry.telemetry_source(TelemetryRequest::Ordinary(request));
        };
        let recipe = recipe(request)?;
        let RecipeAdmission::BuiltinSafety(policy) = &recipe.admission else { return Err(invalid_page()) };
        let profile = SourceProfileAdmission::for_builtin(
            digest(b"fixture-source"),
            *policy.clone(),
            Some(RecipeCostScope::from_diagnostic(case, &recipe.selector)),
            request.budget.clone(),
            || true,
        )?;
        telemetry.telemetry_source(TelemetryRequest::Profiled { request, profile: &profile })
    }
}

fn invalid_page() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

/// The declared read that answers this request.
fn recipe(request: &CollectionRequest) -> Result<RecipeDescriptor> {
    let mut recipes = culprit_provider_roster::mssql::declaration().recipes.into_iter();
    recipes.find(|recipe| recipe.accepts(request)).ok_or_else(invalid_page)
}

pub(crate) fn capture_request(subject: CollectionSubject, selection: CollectionSelection) -> Result<CollectionRequest> {
    let mut request = CollectionRequest { subject, selection, budget: CollectionBudget::default() };
    request.budget = request.budget.intersection(&recipe(&request)?.budget);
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
