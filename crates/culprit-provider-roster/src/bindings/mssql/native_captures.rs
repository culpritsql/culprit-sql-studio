//! Run the installed SQL Server binding under the shared sealed capture fixture.

use super::MssqlBinding;
use crate::mssql::telemetry::*;
use crate::{TelemetryProvider, TelemetryRequest};
use culprit_model::error::Result;
use culprit_model::{CaptureIdentity, error_detail::CollectionStop};
use culprit_mssql_provider::{MssqlProvider, native_test_support::shutdown_state};
use culprit_native_collector::collector::{
    analytical::test_support::{fixture_capture_route, native_capture},
    capture::{CaptureAdmission, SourceFactory},
    outbox::{CompletedCaptureBudget, CompletedCaptureLookup, CompletedSnapshot},
};
use culprit_protocol::{CollectionBudget, CollectionSubject};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

mod backup_history;
mod blocking;
mod catalog;
mod cdc;
mod census;
mod change_feed;
mod cleanup;
mod compilation_cost;
mod current_work;
mod every_read;
mod full_text;
mod hidden_code;
mod history;
mod holders;
mod investigation_cost;
mod jobs;
mod mars_census;
mod monitoring_login;
mod native_failures;
mod page_wait;
mod pool_operational;
pub(crate) mod questions;
mod readable_member;
mod replica_workload;
mod replication;
mod request_memory;
mod rowgroups;
mod scalar;
mod schema_queue;
mod shared_deadlocks;
mod shortages;
mod smaller_login;
mod source_diagnostics;
mod state;
mod table_memory;
mod task_space;
mod topology;
mod without_tempdb;
mod writers;
use native_capture::Captured;

const SAVED_ID: &str = "owned-native-capture-route";

pub(crate) struct OwnedCaptures {
    retained: native_capture::OwnedCaptures,
    provider: MssqlBinding,
}

impl OwnedCaptures {
    pub(crate) fn new(provider: MssqlProvider) -> Result<Self> {
        Ok(Self { retained: native_capture::OwnedCaptures::new()?, provider: MssqlBinding::bind(provider) })
    }

    async fn capture(&mut self, selection: CollectionSelection, cancellation: &CancellationToken) -> Result<Captured> {
        self.capture_on_subject(selection, CollectionSubject::Database, cancellation).await
    }

    async fn capture_on_subject(
        &mut self,
        selection: CollectionSelection,
        subject: CollectionSubject,
        cancellation: &CancellationToken,
    ) -> Result<Captured> {
        let request = CollectionRequest { subject, selection, budget: CollectionBudget::default() };
        self.capture_request(request, cancellation).await
    }

    async fn capture_request(
        &mut self,
        provisional: CollectionRequest,
        cancellation: &CancellationToken,
    ) -> Result<Captured> {
        Box::pin(async {
            let request = Self::bound_request(provisional)?;
            let provider = &self.provider;
            let retained_plans =
                request.selection == CollectionSelection::plain_snapshot(SnapshotDataset::RetainedPlans);
            self.retained
                .capture_saved(
                    "owned-native-capture-fixture",
                    fixture_capture_route(SAVED_ID),
                    request,
                    cancellation,
                    |capture| InstalledSource { provider, diagnostic: retained_plans.then(|| capture.clone()) },
                )
                .await
        })
        .await
    }

    /// Open the capture as the collector schedules it, under the built-in profile that the adapter declares.
    async fn capture_scheduled(
        &mut self,
        selection: CollectionSelection,
        cancellation: &CancellationToken,
    ) -> Result<Captured> {
        let subject = CollectionSubject::Database;
        let request =
            Self::bound_request(CollectionRequest { subject, selection, budget: CollectionBudget::default() })?;
        let profile = super::telemetry_routes::builtin_admission(&request, || true);
        let (provider, asked) = (&self.provider, request.clone());
        let source = |_: &CaptureIdentity| {
            let source = super::telemetry_routes::scheduled_source(provider, &asked, &profile);
            super::outbox_capture::SingleSource::new(asked.clone(), source.expect("a declared read has its source"))
        };
        let route = fixture_capture_route(SAVED_ID);
        Box::pin(self.retained.capture_saved("owned-native-capture-fixture", route, request, cancellation, source))
            .await
    }

    fn bound_request(provisional: CollectionRequest) -> Result<CollectionRequest> {
        let recipe = crate::mssql::recipes::declarations()
            .into_iter()
            .find(|recipe| recipe.accepts(&provisional))
            .ok_or_else(|| culprit_model::error::Error::invalid("native fixture recipe not declared"))?;
        Ok(CollectionRequest { budget: provisional.budget.intersection(&recipe.budget), ..provisional })
    }

    async fn capture_prepared(
        &mut self,
        request: CollectionRequest,
        source: Box<TelemetrySource>,
        cancellation: &CancellationToken,
    ) -> Result<Captured> {
        Box::pin(async {
            self.retained
                .capture_saved_once(
                    "owned-native-capture-fixture",
                    fixture_capture_route(SAVED_ID),
                    request.clone(),
                    cancellation,
                    |_| super::outbox_capture::SingleSource::new(request, source),
                )
                .await
        })
        .await
    }

    async fn verify_retained(&mut self, capture: &Captured) -> Result<()> {
        self.retained.verify_retained(capture).await
    }

    async fn read_snapshot<T: Send + 'static>(
        &self,
        capture: &Captured,
        dataset: SnapshotDataset,
        cancellation: &CancellationToken,
        project: impl FnOnce(CompletedSnapshot) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let budget = CompletedCaptureBudget::default();
        let operation = culprit_model::limits::OperationGuard::new(budget.timeout)?;
        let expected = capture.capture_ref()?;
        let delivery = self.retained.delivery();
        let read = delivery.with_completed_snapshot(
            CompletedCaptureLookup {
                connection_id: SAVED_ID,
                observation_id: &capture.manifest.capture.observation_id,
            },
            dataset,
            budget,
            operation.handle(),
            (),
            move |original| {
                if original.capture() != &expected {
                    return Err(culprit_mssql::row::invalid_data());
                }
                project(original)
            },
        );
        tokio::pin!(read);
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => {
                drop(operation);
                let _ = read.await;
                Err(CollectionStop::Cancelled.error())
            }
            result = &mut read => result,
        }
    }
}

struct InstalledSource<'a> {
    provider: &'a MssqlBinding,
    diagnostic: Option<CaptureIdentity>,
}

#[async_trait::async_trait]
impl SourceFactory<BuiltinCaptureFiles> for InstalledSource<'_> {
    fn capture_admission(&self) -> Arc<dyn CaptureAdmission<BuiltinCaptureFiles>> {
        culprit_native_collector::collector::capture::test_capture_admission()
    }

    async fn open(&self, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        let source = self.provider.telemetry_source(TelemetryRequest::Ordinary(request))?;
        assert_eq!(source.query_count(), 0, "native work starts only after the collector owns the source");
        Ok(match &self.diagnostic {
            Some(capture) => source_diagnostics::source(source, capture.clone()),
            None => source,
        })
    }
}

fn require_readable_capture(capture: &Captured) -> Result<()> {
    let metrics = capture
        .manifest
        .read_metrics
        .as_ref()
        .ok_or_else(|| culprit_model::error::Error::invalid("native source accounting absent"))?;
    super::assertions::compatible_read::require_successful_reads(metrics)?;
    super::assertions::compatible_read::require_readable_source(capture.source()?)
}
