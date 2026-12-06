//! Run the installed SQL Server binding under the shared sealed capture fixture.
use super::MssqlBinding;
use culprit_collector_host::{
    analytical::test_support::{fixture_capture_route, native_capture},
    capture::{CaptureAdmission, SourceFactory},
};
use culprit_core::{Result, TelemetryProvider, telemetry::*};
use culprit_mssql_provider::MssqlProvider;
use culprit_read::cancellation::CollectionCancellation;
use std::sync::Arc;

mod backup_history;
mod change_feed;
mod history;
use native_capture::Captured;

struct OwnedCaptures {
    retained: native_capture::OwnedCaptures,
    provider: MssqlBinding,
}

impl OwnedCaptures {
    fn new(provider: MssqlProvider) -> Result<Self> {
        Ok(Self { retained: native_capture::OwnedCaptures::new()?, provider: MssqlBinding(provider) })
    }

    async fn capture(
        &mut self,
        selection: CollectionSelection,
        cancellation: &CollectionCancellation,
    ) -> Result<Captured> {
        let provisional =
            CollectionRequest { subject: CollectionSubject::Database, selection, budget: CollectionBudget::default() };
        let recipe = culprit_mssql_provider::telemetry_recipes()
            .into_iter()
            .find(|recipe| recipe.accepts(&provisional))
            .ok_or_else(|| culprit_core::Error::invalid("native fixture recipe not declared"))?;
        let request = CollectionRequest { budget: provisional.budget.intersection(&recipe.budget), ..provisional };
        let provider = &self.provider;
        self.retained
            .capture_saved(
                "owned-native-capture-fixture",
                fixture_capture_route("owned-native-capture-route"),
                request,
                cancellation,
                |_| InstalledSource(provider),
            )
            .await
    }

    async fn verify_retained(&mut self, capture: &Captured) -> Result<()> {
        self.retained.verify_retained(capture).await
    }
}

struct InstalledSource<'a>(&'a MssqlBinding);

#[async_trait::async_trait]
impl SourceFactory<BuiltinCaptureFiles> for InstalledSource<'_> {
    fn capture_admission(&self) -> Arc<dyn CaptureAdmission<BuiltinCaptureFiles>> {
        crate::capture_fixture_roster()
    }

    async fn open(&self, request: &CollectionRequest) -> Result<Box<dyn TelemetrySource>> {
        self.0.telemetry_source(request)
    }
}

fn shutdown_state(shutdown: SourceShutdown) -> &'static str {
    match shutdown {
        SourceShutdown::Quiescent => "quiescent",
        SourceShutdown::Unconfirmed => "unconfirmed",
    }
}
