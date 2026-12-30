//! A read asks for its admission when it is ready to start. The durable reservation then grants a bounded start window,
//! so waiting on disk can neither use up an admission nor authorize a late native start.

use super::{
    FleetBackend, FleetJournal, FleetMetadataFailure, FleetMetadataResult, FleetSourceAdmission, Scheduler,
    schedule::recorded_cost,
};
use crate::collector::capture::{Admits, CaptureResult, ReadAdmission, ReadStage};
use crate::collector::outbox::Outbox;
use culprit_core::telemetry::*;
use culprit_model::error_detail::{CollectionStop, DeliveryProblem};
use culprit_model::locate_error;
use culprit_model::{Error, Result};
use culprit_protocol::{
    CollectionBudget, CollectionStatus, SourceWorkState,
    collector_fleet::{DiagnosticAttemptReceipt, IntervalDiscoveryPage, IntervalDiscoveryRequest},
    read_metrics::ReadCost,
};
use std::collections::BTreeMap;
use std::sync::{
    Mutex, OnceLock, PoisonError,
    atomic::{AtomicBool, Ordering},
};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// A question that was planned for one source.
pub(super) struct PlannedQuestion<'a> {
    /// The source has to be the same one still.
    pub route: &'a str,
    pub intent: &'a DiagnosticInvestigationIntent,
    /// Asked again right before the first statement.
    pub is_permitted: &'a (dyn Fn() -> Result<bool> + Send + Sync),
}

pub(super) struct AdmittedBackend<'a> {
    backend: &'a dyn FleetBackend<BuiltinCaptureFiles>,
    turn: Turn<'a>,
    claimed: AtomicBool,
    prepared: OnceLock<Prepared>,
    capture: Mutex<AdmittedCapture>,
    stages: Mutex<Stages>,
}
/// When the read reached each stage.
pub(super) type Stages = BTreeMap<ReadStage, Instant>;
/// The turn that the scheduler gave to a read. The read turns it into an admission when it is ready to start.
pub(super) enum Turn<'a> {
    Waiting {
        scheduler: Mutex<&'a mut Scheduler>,
        journal: &'a FleetJournal,
        /// The start of the scheduler's clock.
        started: Instant,
        /// Nobody knows what the journal holds after a write that failed, so nothing more may start.
        failure: Mutex<Option<Error>>,
    },
    #[cfg(any(test, feature = "test-support"))]
    Admitted(Instant),
}
impl Turn<'_> {
    async fn save(&self) -> Result<()> {
        let (scheduler, journal, started, failure) = match self {
            Self::Waiting { scheduler, journal, started, failure } => (scheduler, journal, started, failure),
            #[cfg(any(test, feature = "test-support"))]
            Self::Admitted(_) => return Ok(()),
        };
        let saved = async {
            let wall = culprit_collector::clock::now();
            let checkpoint = scheduler.lock().map_err(poisoned)?.admission_checkpoint(started.elapsed(), wall)?;
            let clock = journal.update_scheduler(checkpoint).await?;
            scheduler.lock().map_err(poisoned)?.persisted(clock)
        }
        .await;
        if let Err(error) = &saved {
            *failure.lock().map_err(poisoned)? = Some(error.clone());
        }
        saved
    }
}
fn poisoned<T>(_: std::sync::PoisonError<T>) -> Error {
    locate_error!(CollectionStop::CancellationUnconfirmed.error())
}
/// What the read was prepared for. It's checked again when the read asks for its admission.
struct Prepared {
    connection: String,
    route_revision: Option<String>,
}
#[async_trait::async_trait]
impl Admits for AdmittedBackend<'_> {
    fn recheck(&self) -> Result<()> {
        let prepared =
            self.prepared.get().ok_or_else(|| locate_error!(CollectionStop::CancellationUnconfirmed.error()))?;
        if self.backend.route_revision(&prepared.connection)? != prepared.route_revision {
            return Err(locate_error!(CollectionStop::SourceChanged.error(), "fleet.admission.same_route"));
        }
        Ok(())
    }
    async fn save(&self) -> Result<()> {
        self.turn.save().await
    }
    fn reached(&self, stage: ReadStage) {
        self.stages.lock().unwrap_or_else(PoisonError::into_inner).insert(stage, Instant::now());
    }
}
/// A question that lost its permission while it was prepared or admitted isn't sent.
struct Question<'q, 'b> {
    backend: &'q AdmittedBackend<'b>,
    is_permitted: &'q (dyn Fn() -> Result<bool> + Send + Sync),
}
#[async_trait::async_trait]
impl Admits for Question<'_, '_> {
    fn recheck(&self) -> Result<()> {
        if !(self.is_permitted)()? {
            return Err(locate_error!(CollectionStop::SourceChanged.error(), "fleet.admission.question_permitted"));
        }
        self.backend.recheck()
    }
    async fn save(&self) -> Result<()> {
        self.backend.save().await
    }
    fn reached(&self, stage: ReadStage) {
        self.backend.reached(stage);
    }
}
impl FleetSourceAdmission<'_> {
    /// Why the source never got this read, if its admission was refused or came too late. What was prepared for such a
    /// read shows nothing, so its owner gives it back.
    pub fn unsent(&self, result: &Result<CaptureResult>, source_work: SourceWorkState) -> Option<Error> {
        if matches!(source_work, SourceWorkState::Active | SourceWorkState::Unconfirmed) {
            return None;
        }
        let error = match result {
            Err(error) => error.clone(),
            Ok(CaptureResult { manifest, diagnostic }) => {
                let CollectionStatus::Incomplete(stopped) = manifest.status else { return None };
                match diagnostic {
                    Some(diagnostic) => stopped.error().with_diagnostic(diagnostic.clone()),
                    None => stopped.error(),
                }
            }
        };
        let is_late = CollectionStop::from_error(&error) == CollectionStop::AdmissionExpired;
        (is_late || self.start.window().is_err()).then_some(error)
    }
}
struct AdmittedCapture {
    source_work: SourceWorkState,
    attempt: Option<DiagnosticAttemptReceipt>,
    /// What the read used, also when its answer is refused afterwards.
    cost: ReadCost,
}
impl<'a> AdmittedBackend<'a> {
    pub fn waiting(
        backend: &'a dyn FleetBackend<BuiltinCaptureFiles>,
        scheduler: &'a mut Scheduler,
        journal: &'a FleetJournal,
        started: Instant,
    ) -> Self {
        let scheduler = Mutex::new(scheduler);
        Self::on(backend, Turn::Waiting { scheduler, journal, started, failure: Mutex::default() })
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn new(backend: &'a dyn FleetBackend<BuiltinCaptureFiles>, admitted_at: Instant) -> Self {
        Self::on(backend, Turn::Admitted(admitted_at))
    }
    fn on(backend: &'a dyn FleetBackend<BuiltinCaptureFiles>, turn: Turn<'a>) -> Self {
        Self {
            backend,
            turn,
            claimed: AtomicBool::new(false),
            prepared: OnceLock::new(),
            capture: Mutex::new(AdmittedCapture {
                source_work: SourceWorkState::NotStarted,
                attempt: None,
                cost: ReadCost::default(),
            }),
            stages: Mutex::default(),
        }
    }
    pub fn stages(&self) -> Stages {
        self.stages.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
    /// Why the admission couldn't be saved, if that is what happened.
    pub fn failure(&self) -> Option<Error> {
        match &self.turn {
            Turn::Waiting { failure, .. } => {
                failure.lock().map_or_else(|error| Some(poisoned(error)), |mut failure| failure.take())
            }
            #[cfg(any(test, feature = "test-support"))]
            Turn::Admitted(_) => None,
        }
    }
    /// One turn is good for one read.
    fn prepare(
        &self,
        connection: &str,
        _budget: &CollectionBudget,
        expected: Option<&str>,
    ) -> Result<FleetSourceAdmission<'_>> {
        if self.claimed.compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed).is_err() {
            return Err(locate_error!(CollectionStop::QueryLimit.error()));
        }
        let route_revision = self.backend.route_revision(connection)?;
        if expected.is_some_and(|expected| route_revision.as_deref() != Some(expected)) {
            return Err(locate_error!(CollectionStop::SourceChanged.error()));
        }
        self.prepared
            .set(Prepared { connection: connection.to_owned(), route_revision: route_revision.clone() })
            .map_err(|_| locate_error!(CollectionStop::QueryLimit.error()))?;
        let start = match self.turn {
            Turn::Waiting { .. } => ReadAdmission::asked_of(self),
            #[cfg(any(test, feature = "test-support"))]
            Turn::Admitted(at) => {
                use crate::collector::capture::CollectionAdmissionWindow;

                ReadAdmission::granted(CollectionAdmissionWindow::new(at, _budget)?)
            }
        };
        let statements = match &self.turn {
            Turn::Waiting { journal, .. } => Some(journal.seen_statements()),
            #[cfg(any(test, feature = "test-support"))]
            Turn::Admitted(_) => None,
        };
        let when_busy = match &self.turn {
            Turn::Waiting { scheduler, .. } => scheduler.lock().map_err(poisoned)?.when_busy(),
            #[cfg(any(test, feature = "test-support"))]
            Turn::Admitted(_) => Default::default(),
        };
        let (investigation, profile, definitions) = (None, None, None);
        Ok(FleetSourceAdmission { start, route_revision, investigation, profile, definitions, statements, when_busy })
    }
    pub fn used_route_revision(&self) -> Option<&str> {
        self.prepared.get().and_then(|prepared| prepared.route_revision.as_deref())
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
        let admission = self.prepare(connection, &request.budget, None).map_err(FleetMetadataFailure::not_started)?;
        self.backend.discover(connection, request, admission).await
    }
    pub async fn definitions(
        &self,
        connection: &str,
        request: &culprit_protocol::query_definitions::hydration::BodyRequest,
        original_route: &str,
    ) -> FleetMetadataResult<culprit_protocol::query_definitions::hydration::BodyBatch> {
        let admission = self
            .prepare(connection, &request.budget, Some(original_route))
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
        let mut admission = self.prepare(&job.connection, &request.budget, None)?;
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
        let admission = self.prepare(connection, &request.budget, None)?;
        self.capture_admitted(connection, request, outbox, cancellation, admission).await
    }
    pub async fn capture_routed(
        &self,
        connection: &str,
        request: CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CancellationToken,
        planned: PlannedQuestion<'_>,
    ) -> Result<CaptureResult> {
        let PlannedQuestion { route, intent, is_permitted } = planned;
        let mut admission = self.prepare(connection, &request.budget, Some(route))?;
        if !intent.is_valid()
            || &request.budget != intent.qualification.budget()
            || request.selection != intent.selection()?
            || request.subject != intent.subject()
        {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        admission.investigation = Some(intent.clone());
        let question = Question { backend: self, is_permitted };
        admission.start = ReadAdmission::asked_of(&question);
        self.capture_admitted(connection, request, outbox, cancellation, admission).await
    }
    async fn capture_admitted(
        &self,
        connection: &str,
        request: CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CancellationToken,
        admission: FleetSourceAdmission<'_>,
    ) -> Result<CaptureResult> {
        let is_question = admission.investigation.is_some();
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
            // Whoever asked a question judges what came back for it.
            let is_other = |attempt: &DiagnosticAttemptReceipt| attempt.capture != manifest.capture;
            if !is_question
                && (manifest.investigation_intent()?.is_some() || outcome.attempt.as_ref().is_some_and(is_other))
            {
                return Err(locate_error!(DeliveryProblem::Integrity.error()));
            }
        }
        if is_question
            && outcome.source_work == SourceWorkState::Quiescent
            && outcome.result.is_err()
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
    matches!(
        manifest.status,
        CollectionStatus::Incomplete(
            CollectionStop::AdmissionExpired | CollectionStop::TimedOut | CollectionStop::Cancelled
        )
    ) && manifest.finished_at.is_some()
        && manifest.description.is_none()
        && manifest.source_queries == 0
        && manifest.read_metrics.is_none()
        && manifest.files.iter().all(|file| file.rows == 0 && file.pages == 0 && file.bytes == 0)
}

#[cfg(test)]
mod tests;
