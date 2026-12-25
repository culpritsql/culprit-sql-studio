//! A durable reservation grants a bounded start window; waiting on disk cannot authorize a late native start.

use super::{
    FleetBackend, FleetMetadataFailure, FleetMetadataResult, FleetSourceAdmission, schedule::recorded_cost,
    scheduler::ADMISSION_START_WINDOW,
};
use crate::collector::capture::{CaptureResult, CollectionAdmissionWindow};
use crate::collector::outbox::Outbox;
use culprit_core::telemetry::*;
use culprit_model::Result;
use culprit_model::error_detail::{CollectionStop, DeliveryProblem};
use culprit_model::locate_error;
use culprit_protocol::{
    CollectionBudget, CollectionStatus, SourceWorkState,
    collector_fleet::{DiagnosticAttemptReceipt, IntervalDiscoveryPage, IntervalDiscoveryRequest},
    read_metrics::ReadCost,
};
use std::sync::{
    Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

pub(super) struct AdmittedBackend<'a> {
    backend: &'a dyn FleetBackend<BuiltinCaptureFiles>,
    admitted_at: Instant,
    start_before: Instant,
    claimed: AtomicBool,
    dispatch_route: OnceLock<Option<String>>,
    capture: Mutex<AdmittedCapture>,
}
struct AdmittedCapture {
    source_work: SourceWorkState,
    attempt: Option<DiagnosticAttemptReceipt>,
    /// What the read used, also when its answer is refused afterwards.
    cost: ReadCost,
}
impl<'a> AdmittedBackend<'a> {
    pub fn new(backend: &'a dyn FleetBackend<BuiltinCaptureFiles>, admitted_at: Instant) -> Self {
        Self {
            backend,
            admitted_at,
            start_before: admitted_at + ADMISSION_START_WINDOW,
            claimed: AtomicBool::new(false),
            dispatch_route: OnceLock::new(),
            capture: Mutex::new(AdmittedCapture {
                source_work: SourceWorkState::NotStarted,
                attempt: None,
                cost: ReadCost::default(),
            }),
        }
    }
    fn check(&self) -> Result<()> {
        if Instant::now() >= self.start_before {
            return Err(locate_error!(CollectionStop::TimedOut.error()));
        }
        if self.claimed.compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed).is_err() {
            return Err(locate_error!(CollectionStop::QueryLimit.error()));
        }
        Ok(())
    }
    fn context(
        &self,
        connection: &str,
        budget: &CollectionBudget,
        expected: Option<&str>,
    ) -> Result<FleetSourceAdmission> {
        self.check()?;
        let window = CollectionAdmissionWindow::new(self.admitted_at, budget)?;
        let route_revision = self.backend.route_revision(connection)?;
        if expected.is_some_and(|expected| route_revision.as_deref() != Some(expected)) {
            return Err(locate_error!(CollectionStop::SourceChanged.error()));
        }
        window.check_start()?;
        self.dispatch_route
            .set(route_revision.clone())
            .map_err(|_| locate_error!(CollectionStop::QueryLimit.error()))?;
        Ok(FleetSourceAdmission { window, route_revision, investigation: None, profile: None, definitions: None })
    }
    pub fn used_route_revision(&self) -> Option<&str> {
        self.dispatch_route.get().and_then(|revision| revision.as_deref())
    }
    pub fn source_work(&self) -> SourceWorkState {
        self.capture.lock().map_or(SourceWorkState::Unconfirmed, |state| state.source_work)
    }
    pub fn cost(&self) -> ReadCost {
        self.capture.lock().map_or(ReadCost::default(), |state| state.cost)
    }
    pub fn attempt(&self) -> Result<Option<DiagnosticAttemptReceipt>> {
        self.capture
            .lock()
            .map(|state| state.attempt.clone())
            .map_err(|_| locate_error!(CollectionStop::CancellationUnconfirmed.error()))
    }
    fn record_capture(&self, capture: AdmittedCapture) -> Result<()> {
        *self.capture.lock().map_err(|_| locate_error!(CollectionStop::CancellationUnconfirmed.error()))? = capture;
        Ok(())
    }
    pub async fn discover(
        &self,
        connection: &str,
        request: &IntervalDiscoveryRequest,
    ) -> FleetMetadataResult<IntervalDiscoveryPage> {
        let admission = self.context(connection, &request.budget, None).map_err(FleetMetadataFailure::not_started)?;
        self.backend.discover(connection, request, admission).await
    }
    pub async fn definitions(
        &self,
        connection: &str,
        request: &culprit_protocol::query_definitions::hydration::BodyRequest,
        original_route: &str,
    ) -> FleetMetadataResult<culprit_protocol::query_definitions::hydration::BodyBatch> {
        let admission = self
            .context(connection, &request.budget, Some(original_route))
            .map_err(FleetMetadataFailure::not_started)?;
        self.backend.definitions(connection, request, admission).await
    }
    pub async fn capture_history(
        &self,
        job: &super::schedule::Job,
        request: CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CancellationToken,
        journal: &super::FleetJournal,
        reasons: std::collections::BTreeMap<String, culprit_model::plan::PayloadUnavailable>,
    ) -> Result<(CaptureResult, Vec<culprit_protocol::query_definitions::hydration::MissingBody>)> {
        let mut admission = self.context(&job.connection, &request.budget, None)?;
        let index =
            admission.route_revision.as_deref().map(|route| journal.definition_index(&job.key, route)).transpose()?;
        let index = index.map(|index| index.explained_by(reasons));
        admission.definitions = index.clone();
        let capture = self.capture_admitted(&job.connection, request, outbox, cancellation, admission).await?;
        let missing = match index {
            Some(index) if capture.manifest.status == CollectionStatus::Complete => index.take_missing()?,
            _ => Vec::new(),
        };
        Ok((capture, missing))
    }
    pub async fn capture(
        &self,
        connection: &str,
        request: CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CancellationToken,
    ) -> Result<CaptureResult> {
        let admission = self.context(connection, &request.budget, None)?;
        self.capture_admitted(connection, request, outbox, cancellation, admission).await
    }
    pub async fn capture_routed(
        &self,
        connection: &str,
        request: CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CancellationToken,
        expected_route: &str,
        intent: &DiagnosticInvestigationIntent,
    ) -> Result<CaptureResult> {
        let mut admission = self.context(connection, &request.budget, Some(expected_route))?;
        if !intent.is_valid()
            || &request.budget != intent.qualification.budget()
            || request.selection != intent.selection()?
            || request.subject != intent.subject()
        {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        admission.investigation = Some(intent.clone());
        self.capture_admitted(connection, request, outbox, cancellation, admission).await
    }
    async fn capture_admitted(
        &self,
        connection: &str,
        request: CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CancellationToken,
        admission: FleetSourceAdmission,
    ) -> Result<CaptureResult> {
        let expected = admission.investigation.as_ref().map(DiagnosticInvestigationIntent::key).transpose()?;
        self.record_capture(AdmittedCapture {
            source_work: SourceWorkState::Active,
            attempt: None,
            cost: ReadCost::default(),
        })?;
        let outcome = self.backend.capture(connection, request, outbox, cancellation, admission).await;
        let unconfirmed = matches!(outcome.source_work, SourceWorkState::Active | SourceWorkState::Unconfirmed)
            || outcome.source_work == SourceWorkState::NotStarted
                && outcome.result.as_ref().is_ok_and(|manifest| !stopped_before_dispatch(manifest))
            || outcome.result.as_ref().is_err_and(|error| {
                error.detail
                    == Some(culprit_model::ErrorDetail::CollectionStopped(CollectionStop::CancellationUnconfirmed))
            })
            || outcome.result.as_ref().is_ok_and(|manifest| {
                manifest.status == CollectionStatus::Incomplete(CollectionStop::CancellationUnconfirmed)
            });
        self.record_capture(AdmittedCapture {
            source_work: if unconfirmed { SourceWorkState::Unconfirmed } else { outcome.source_work },
            attempt: outcome.attempt.clone(),
            cost: outcome.result.as_ref().map_or(ReadCost::default(), recorded_cost),
        })?;
        if unconfirmed {
            let error = locate_error!(
                CollectionStop::CancellationUnconfirmed.error(),
                "fleet.capture.source_shutdown_confirmed"
            );
            let diagnostic = match &outcome.result {
                Ok(manifest)
                    if manifest.status == CollectionStatus::Incomplete(CollectionStop::CancellationUnconfirmed) =>
                {
                    outcome.diagnostic
                }
                Err(error)
                    if error.detail
                        == Some(culprit_model::ErrorDetail::CollectionStopped(
                            CollectionStop::CancellationUnconfirmed,
                        )) =>
                {
                    error.diagnostic().cloned().map(Box::new)
                }
                _ => None,
            };
            return Err(match diagnostic {
                Some(diagnostic) => error.with_diagnostic(diagnostic),
                None => error,
            });
        }
        if outcome.attempt.as_ref().is_some_and(|attempt| !attempt.is_valid()) {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        if let Ok(manifest) = &outcome.result {
            if manifest.status == CollectionStatus::Complete
                && (!manifest.references.is_valid() || !manifest.references.integrity_complete)
            {
                return Err(locate_error!(CollectionStop::InvalidPage.error()));
            }
            let actual = manifest.investigation_intent()?.map(|intent| intent.key()).transpose()?;
            if actual != expected || outcome.attempt.as_ref().is_some_and(|attempt| attempt.capture != manifest.capture)
            {
                return Err(locate_error!(DeliveryProblem::Integrity.error()));
            }
        }
        if expected.is_some()
            && (outcome.source_work == SourceWorkState::Quiescent || outcome.result.is_ok())
            && outcome.attempt.is_none()
        {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        outcome.result.map(|manifest| CaptureResult { manifest, diagnostic: outcome.diagnostic })
    }
}

// A manifest may be sealed while waiting for admission or authentication. Never accept a
// pre-dispatch receipt for a completed capture or one that carries native evidence.
fn stopped_before_dispatch(manifest: &CollectionManifest) -> bool {
    matches!(manifest.status, CollectionStatus::Incomplete(CollectionStop::TimedOut | CollectionStop::Cancelled))
        && manifest.finished_at.is_some()
        && manifest.description.is_none()
        && manifest.source_queries == 0
        && manifest.read_metrics.is_none()
        && manifest.files.iter().all(|file| file.rows == 0 && file.pages == 0 && file.bytes == 0)
}

#[cfg(test)]
mod tests;
