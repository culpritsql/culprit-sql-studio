//! Revalidate one admitted question before delegating to the shared native capture lifecycle.

use super::evidence::{
    Authority, ExecutionAdmissionStatus, resolve_optional_evidence, resolve_question, verify_execution_admission,
};
use super::queue::{check_record, lose};
use super::refusals::without_answer;
use super::routes::RouteBinding;
use super::*;
use crate::collector::diagnostics::record_investigation;
use crate::collector::fleet::FleetBackend;
use crate::collector::fleet::FleetJournal;
use crate::collector::fleet::admission::{AdmittedBackend, PlannedQuestion};
use crate::collector::fleet::admission_state::FocusedJob;
use crate::collector::fleet::scheduler::FocusRetry;
use crate::collector::fleet::scheduler::Outcome;
use crate::collector::fleet::storage::CaptureStorage;
use crate::collector::fleet::work;
use culprit_model::locate_error;
use culprit_model::{
    CaptureIdentity,
    error_detail::{CollectionStop, DeliveryProblem, OutboxProblem},
};
use culprit_protocol::{
    CollectionBudget, CollectionStatus, DiagnosticCaptureRef, FleetCollectionEvent, FleetWork, SourceWorkState,
    collector_fleet::{DiagnosticAnalysisIssue, DiagnosticAttemptReceipt},
};
use std::sync::OnceLock;
use tokio_util::sync::CancellationToken;

/// A question that may be asked, as long as nothing of this changes until the read starts.
struct ReadyInvestigation<'a> {
    target: &'a FleetTarget,
    binding: &'a RouteBinding,
    budget: CollectionBudget,
    authority: Box<Authority<'a>>,
}
impl ReadyInvestigation<'_> {
    /// Checks once more what may have changed while the evidence was read. It reads nothing itself.
    fn refusal(&self, backend: &dyn FleetBackend<BuiltinCaptureFiles>) -> Result<Option<DiagnosticAnalysisIssue>> {
        if self.binding.budget(backend, self.target)?.as_ref() != Some(&self.budget) {
            return Ok(Some(DiagnosticAnalysisIssue::PolicyChanged));
        }
        self.authority.refusal(backend, &self.target.connection)
    }
}

enum Revalidation<'a> {
    Ready(ReadyInvestigation<'a>),
    Withheld(DiagnosticAnalysisIssue),
    Cancelled,
}

impl Investigations {
    pub async fn execute(
        &self,
        backend: &dyn FleetBackend<BuiltinCaptureFiles>,
        admitted: &AdmittedBackend<'_>,
        journal: &FleetJournal,
        storage: &mut CaptureStorage<'_, NativeRange>,
        job: &FocusedJob,
        cancellation: &CancellationToken,
    ) -> Result<WorkResult> {
        let asked = Box::pin(self.ask(backend, admitted, journal, storage, job, cancellation)).await;
        storage.outbox.finish_step(asked).await
    }

    async fn ask(
        &self,
        backend: &dyn FleetBackend<BuiltinCaptureFiles>,
        admitted: &AdmittedBackend<'_>,
        journal: &FleetJournal,
        storage: &mut CaptureStorage<'_, NativeRange>,
        job: &FocusedJob,
        cancellation: &CancellationToken,
    ) -> Result<WorkResult> {
        let intent =
            journal.focused_intent(&job.key).await?.ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        if !crate::collector::fleet::schedule::matches_intent(job, &intent) {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        let ready = match self.revalidate(backend, storage, job, &intent, cancellation).await? {
            Revalidation::Ready(ready) => ready,
            Revalidation::Withheld(issue) => {
                let question =
                    resolve_question(storage.outbox, &job.connection, &intent.focus, storage.recovery, cancellation);
                match question.await? {
                    Some(_) => {
                        record_attempt(
                            storage,
                            cancellation,
                            &intent,
                            None,
                            SourceWorkState::NotStarted,
                            without_answer(issue.clone()),
                        )
                        .await?;
                    }
                    None if cancellation.is_cancelled() => {
                        return failed(
                            job,
                            locate_error!(CollectionStop::Cancelled.error()),
                            None,
                            SourceWorkState::NotStarted,
                        );
                    }
                    None => {}
                }
                return withheld(job, &issue);
            }
            Revalidation::Cancelled => {
                return failed(
                    job,
                    locate_error!(CollectionStop::Cancelled.error()),
                    None,
                    SourceWorkState::NotStarted,
                );
            }
        };
        record_attempt(
            storage,
            cancellation,
            &intent,
            None,
            SourceWorkState::NotStarted,
            DiagnosticInvestigationOutcome::Admitted,
        )
        .await?;
        let request = CollectionRequest {
            subject: job.subject.clone(),
            selection: intent.selection()?,
            budget: intent.qualification.budget().clone(),
        };
        let refusal = OnceLock::new();
        let is_permitted = || {
            let refused = ready.refusal(backend)?;
            let is_permitted = refused.is_none();
            if let Some(issue) = refused {
                refusal.get_or_init(|| issue);
            }
            Ok(is_permitted)
        };
        let capture = match admitted
            .capture_routed(
                &job.connection,
                request.clone(),
                storage.outbox,
                cancellation,
                PlannedQuestion { route: &ready.binding.revision, intent: &intent, is_permitted: &is_permitted },
            )
            .await
        {
            Ok(capture) => capture,
            Err(error) => {
                let source_work = admitted.source_work();
                let attempt = admitted.attempt()?;
                let refused = refusal.get().cloned();
                let issue =
                    refused.clone().unwrap_or_else(|| capture_failure_issue(&error, attempt.as_ref(), source_work));
                // Persist the owner receipt before failure classification can stop the fleet for uncertain closure.
                let is_doubted = record_attempt(
                    storage,
                    cancellation,
                    &intent,
                    attempt.clone(),
                    source_work,
                    without_answer(issue.clone()),
                )
                .await?;
                if refused.is_some() || issue == DiagnosticAnalysisIssue::EvidenceUnavailable {
                    return Ok(WorkResult { is_doubted, ..withheld(job, &issue)? });
                }
                let failure = failed(job, error, attempt.map(|attempt| attempt.capture), source_work)?;
                return Ok(WorkResult { cost: admitted.cost(), is_doubted, ..failure });
            }
        };
        let manifest = &capture.manifest;
        if manifest.request != request {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        if let Some(source) = &manifest.description {
            source.matches_request(&request)?;
        }
        let attempt = admitted.attempt()?.ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        let mut found = None;
        let result = if manifest.status == CollectionStatus::Complete
            && matches!(intent.focus, DiagnosticFocus::SourceRead { .. } | DiagnosticFocus::RecordedExecution { .. })
        {
            let source =
                manifest.description.as_ref().ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
            if !super::queue::result_matches_intent(source, manifest.investigation.as_ref(), &intent)? {
                return Err(locate_error!(DeliveryProblem::Integrity.error()));
            }
            Some(DiagnosticCaptureRef {
                capture: manifest.capture.clone(),
                manifest_sha256: attempt
                    .manifest_sha256
                    .clone()
                    .ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?,
                source_scope_id: source.captured_range()?.scope_id,
            })
        } else if manifest.status == CollectionStatus::Complete {
            let input = storage
                .outbox
                .diagnostic_input(&manifest.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
                .await?;
            if input.parent.capture != manifest.capture
                || manifest.description.as_ref() != Some(&input.source)
                || !super::queue::result_matches_intent(&input.source, manifest.investigation.as_ref(), &intent)?
            {
                return Err(locate_error!(DeliveryProblem::Integrity.error()));
            }
            found = intent.focus.found(&input.source, input.rows.iter().map(|row| &row.row.record))?;
            Some(input.parent)
        } else {
            None
        };
        let mut completed = work::completed_for(job.into(), capture, admitted.source_work(), None, Outcome::Complete)?;
        completed.outcome = match result {
            Some(result) => {
                if !matches!(intent.focus, DiagnosticFocus::SourceRead { .. }) {
                    record_attempt(
                        storage,
                        cancellation,
                        &intent,
                        Some(attempt),
                        admitted.source_work(),
                        DiagnosticInvestigationOutcome::Captured { capture: result.clone(), found },
                    )
                    .await?;
                }
                Outcome::FocusedComplete { result }
            }
            None => {
                let issue =
                    event_issue(&completed.event).ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
                completed.is_doubted = record_attempt(
                    storage,
                    cancellation,
                    &intent,
                    Some(attempt.clone()),
                    admitted.source_work(),
                    without_answer(issue),
                )
                .await?;
                retry(completed.outcome, Some(attempt.capture), admitted.source_work())?
            }
        };
        Ok(completed)
    }

    async fn revalidate<'a>(
        &'a self,
        backend: &dyn FleetBackend<BuiltinCaptureFiles>,
        storage: &mut CaptureStorage<'_, NativeRange>,
        job: &FocusedJob,
        intent: &'a DiagnosticInvestigationIntent,
        cancellation: &CancellationToken,
    ) -> Result<Revalidation<'a>> {
        let Some(target) = self.targets.iter().find(|target| target.id == job.target) else {
            return Ok(Revalidation::Withheld(DiagnosticAnalysisIssue::PolicyChanged));
        };
        let Some(binding) = self.bindings.get(&target.id) else {
            return Ok(Revalidation::Withheld(DiagnosticAnalysisIssue::SourceUnavailable {
                code: None,
                stopped: None,
            }));
        };
        if !binding.matches_scope(intent.qualification.scope()) {
            return Ok(Revalidation::Withheld(DiagnosticAnalysisIssue::SourceChanged));
        }
        let Some(revision) = planning::metadata(backend.route_revision(&target.connection))?.flatten() else {
            return Ok(Revalidation::Withheld(DiagnosticAnalysisIssue::SourceUnavailable {
                code: None,
                stopped: None,
            }));
        };
        if revision != binding.revision {
            return Ok(Revalidation::Withheld(DiagnosticAnalysisIssue::SourceChanged));
        }
        // Incidents of the same moment are queued together, so the first one's refusal answers the others too.
        if let Some(issue) = self.bindings.refusal(job) {
            return Ok(Revalidation::Withheld(issue.clone()));
        }
        let Some(catalog) = planning::metadata(backend.telemetry_recipes(&target.connection))? else {
            return Ok(Revalidation::Withheld(DiagnosticAnalysisIssue::Unsupported));
        };
        if let Err(broken) = planning::check_catalog(&catalog) {
            return Ok(Revalidation::Withheld(lose(storage.outbox, intent, job, &broken)));
        }
        let Some(recipe) = catalog.iter().find(|recipe| {
            recipe.id == intent.qualification.recipe_id() && recipe.version == intent.qualification.recipe_version()
        }) else {
            return Ok(Revalidation::Withheld(DiagnosticAnalysisIssue::Unsupported));
        };
        let Some(component) = planning::metadata(backend.qualification_component(&target.connection))? else {
            return Ok(Revalidation::Withheld(DiagnosticAnalysisIssue::SourceUnavailable {
                code: None,
                stopped: None,
            }));
        };
        let Some(component) = component else {
            return Ok(Revalidation::Withheld(DiagnosticAnalysisIssue::CostUnqualified));
        };
        let Some((source, original)) =
            resolve_question(storage.outbox, &job.connection, &intent.focus, storage.recovery, cancellation).await?
        else {
            return Ok(missing_evidence(cancellation));
        };
        if let Err(broken) = check_record(intent, &source, &original) {
            return Ok(Revalidation::Withheld(lose(storage.outbox, intent, job, &broken)));
        }
        if let Some(owner) = &intent.shared_owner {
            let Some((owner_source, owner_row)) =
                resolve_optional_evidence(storage.outbox, &job.connection, owner, storage.recovery, cancellation)
                    .await?
            else {
                return Ok(missing_evidence(cancellation));
            };
            if !intent.matches_shared_owner(&owner_source, &owner_row) {
                let broken = locate_error!(DeliveryProblem::Integrity.error(), "investigation.question.other_owner");
                return Ok(Revalidation::Withheld(lose(storage.outbox, intent, job, &broken)));
            }
        }
        if let Err(broken) = storage.outbox.pin_investigation_parent(intent).await? {
            return Ok(Revalidation::Withheld(lose(storage.outbox, intent, job, &broken)));
        }
        let current = storage
            .outbox
            .diagnostic_input(&intent.focus.parent().capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
            .await?;
        let episode = current
            .checkpoint
            .as_ref()
            .and_then(|checkpoint| checkpoint.episodes.iter().find(|episode| episode.id == intent.episode_id));
        let Some(episode) = episode else {
            return Ok(Revalidation::Withheld(DiagnosticAnalysisIssue::NativeContextGone));
        };
        if !binding.observed_after(episode.last_seen_at.as_str()) {
            return Ok(Revalidation::Withheld(DiagnosticAnalysisIssue::SourceChanged));
        }
        let budget = match binding.usable_budget(backend, target)? {
            Some(budget) if intent.matches_admission(episode, recipe, &component, &budget) => budget,
            _ => return Ok(Revalidation::Withheld(DiagnosticAnalysisIssue::PolicyChanged)),
        };
        let authority = verify_execution_admission(
            backend,
            storage.outbox,
            &job.connection,
            &intent.qualification,
            storage.recovery,
            cancellation,
        );
        match authority.await? {
            ExecutionAdmissionStatus::Verified(authority) => {
                Ok(Revalidation::Ready(ReadyInvestigation { target, binding, budget, authority }))
            }
            ExecutionAdmissionStatus::EvidenceUnavailable => Ok(missing_evidence(cancellation)),
            ExecutionAdmissionStatus::Refused(issue) => Ok(Revalidation::Withheld(issue)),
        }
    }
}

fn missing_evidence(cancellation: &CancellationToken) -> Revalidation<'static> {
    if cancellation.is_cancelled() {
        Revalidation::Cancelled
    } else {
        Revalidation::Withheld(DiagnosticAnalysisIssue::EvidenceUnavailable)
    }
}

/// A question that never reached its capture gives its turn back when the queue is full. The receipt of a
/// capture has to be kept, so it waits for the archive beside this fleet to make room.
///
/// Only what is written down is released. If the incident can't take the receipt of a read that failed, the read counts
/// as unconfirmed work of its source until the source's own record shows that it has ended. True if that is so.
async fn record_attempt(
    storage: &mut CaptureStorage<'_, NativeRange>,
    cancellation: &CancellationToken,
    intent: &DiagnosticInvestigationIntent,
    attempt: Option<DiagnosticAttemptReceipt>,
    source_work: SourceWorkState,
    outcome: DiagnosticInvestigationOutcome,
) -> Result<bool> {
    let waits = attempt.is_some() && storage.recovery.is_some();
    let event = intent.record_attempt(attempt, source_work, outcome)?;
    let mut freed = storage.outbox.room_freed();
    let captured = event.attempt.as_ref().map(|attempt| attempt.capture.clone());
    loop {
        match record_investigation(storage.outbox, event.clone()).await {
            Err(error) if waits && !cancellation.is_cancelled() && storage.outbox.refused_for_room(&error) => {
                tokio::select! { biased; _ = cancellation.cancelled() => {}, _ = freed.changed() => {} }
            }
            result => {
                let recorded = result?;
                return match &captured {
                    Some(capture) if recorded => storage.outbox.release_attempt(capture).await.map(|()| false),
                    Some(capture) => storage.outbox.doubt_attempt(capture).await,
                    None => Ok(false),
                };
            }
        }
    }
}

/// A recovered row may lack local authority for a saved route. Only a refusal before
/// allocation and dispatch is optional. Losing an allocated attempt remains fatal.
fn capture_failure_issue(
    error: &culprit_model::Error,
    attempt: Option<&DiagnosticAttemptReceipt>,
    source_work: SourceWorkState,
) -> DiagnosticAnalysisIssue {
    if source_work == SourceWorkState::NotStarted && attempt.is_none() && super::evidence::evidence_unavailable(error) {
        return DiagnosticAnalysisIssue::EvidenceUnavailable;
    }
    if OutboxProblem::refused_for_room(error)
        || error.detail == Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::Capacity))
    {
        return DiagnosticAnalysisIssue::Capacity;
    }
    refused_issue(error.diagnostic())
        .unwrap_or_else(|| stopped_issue(CollectionStop::from_error(error), Some(error.code)))
}

/// Why an unfinished read has no answer.
pub(super) fn event_issue(event: &FleetCollectionEvent) -> Option<DiagnosticAnalysisIssue> {
    let CollectionStatus::Incomplete(stopped) = event.status else { return None };
    Some(refused_issue(event.diagnostic.as_ref()).unwrap_or_else(|| stopped_issue(stopped, event.error_code)))
}

fn refused_issue(diagnostic: Option<&culprit_model::error::ErrorDiagnostic>) -> Option<DiagnosticAnalysisIssue> {
    diagnostic?.refusal.clone().map(|refusal| DiagnosticAnalysisIssue::Refused { refusal })
}

fn stopped_issue(stopped: CollectionStop, code: Option<culprit_model::ErrorCode>) -> DiagnosticAnalysisIssue {
    match stopped {
        CollectionStop::SourceChanged => DiagnosticAnalysisIssue::SourceChanged,
        CollectionStop::Cancelled => DiagnosticAnalysisIssue::Interrupted,
        CollectionStop::PageLimit
        | CollectionStop::QueryLimit
        | CollectionStop::ByteLimit
        | CollectionStop::RowLimit => DiagnosticAnalysisIssue::BudgetExhausted,
        _ => DiagnosticAnalysisIssue::SourceUnavailable { code, stopped: Some(stopped) },
    }
}

fn withheld(job: &FocusedJob, issue: &DiagnosticAnalysisIssue) -> Result<WorkResult> {
    let stopped = match issue {
        DiagnosticAnalysisIssue::SourceChanged | DiagnosticAnalysisIssue::NativeContextGone => {
            CollectionStop::SourceChanged
        }
        DiagnosticAnalysisIssue::BudgetExhausted => CollectionStop::QueryLimit,
        _ => CollectionStop::SourceNotReady,
    };
    let source_work = SourceWorkState::NotStarted;
    let mut result = failed(job, stopped.error(), None, source_work)?;
    result.outcome = Outcome::FocusedRetry { reason: FocusRetry::Withheld, attempt: None, source_work };
    Ok(result)
}

pub(in crate::collector::fleet) fn failed(
    job: &FocusedJob,
    error: culprit_model::Error,
    attempt: Option<CaptureIdentity>,
    source_work: SourceWorkState,
) -> Result<WorkResult> {
    let mut result = work::failure_for(job.into(), FleetWork::Capture, error, None, Some(source_work))?;
    result.event.capture = attempt.clone();
    result.outcome = retry(result.outcome, attempt, source_work)?;
    Ok(result)
}

fn retry(outcome: Outcome, attempt: Option<CaptureIdentity>, source_work: SourceWorkState) -> Result<Outcome> {
    let reason = match outcome {
        Outcome::More | Outcome::NotReady => FocusRetry::More,
        Outcome::Pressure => FocusRetry::Pressure,
        Outcome::NotStarted => FocusRetry::NotStarted,
        Outcome::AdmissionExpired => FocusRetry::AdmissionExpired,
        Outcome::NoRoom => FocusRetry::NoRoom,
        Outcome::ReadUnavailable | Outcome::ReadFailed => FocusRetry::LocalFailure,
        Outcome::ReadStopped => FocusRetry::Stopped,
        Outcome::Failed => FocusRetry::Failed,
        _ => return Err(locate_error!(CollectionStop::InvalidPage.error())),
    };
    // The attempt is over here, so a read that nobody settled may still run.
    let source_work = if source_work == SourceWorkState::Active { SourceWorkState::Unconfirmed } else { source_work };
    Ok(Outcome::FocusedRetry { reason, attempt, source_work })
}
