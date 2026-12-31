//! Revalidate one admitted question before delegating to the shared native capture lifecycle.

use super::evidence::{
    Authority, ExecutionAdmissionStatus, resolve_optional_evidence, resolve_question, verify_execution_admission,
};
use super::queue::{check_record, held_back, lose_try};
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
use crate::collector::fleet::work::{self, Doubt};
use crate::collector::outbox::{Outbox, is_missing};
use crate::collector::quarantine::code_rule;
use culprit_model::locate_error;
use culprit_model::{
    CaptureIdentity,
    error_detail::{CollectionStop, DeliveryProblem, OutboxProblem},
};
use culprit_protocol::{
    CollectionBudget, CollectionStatus, DiagnosticCaptureRef, FleetCollectionEvent, FleetWork, SourceWorkState, boxed,
    collector_fleet::{DiagnosticAnalysisIssue, DiagnosticAttemptReceipt},
};
use std::{pin::Pin, sync::OnceLock};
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
        let asked = boxed(|| self.ask(backend, admitted, journal, storage, job, cancellation)).await;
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
        let ready = match boxed(|| self.revalidate(backend, storage, job, &intent, cancellation)).await? {
            Revalidation::Ready(ready) => ready,
            Revalidation::Withheld(issue) => {
                let question = boxed(|| {
                    resolve_question(storage.outbox, &job.connection, &intent.focus, storage.recovery, cancellation)
                });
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
                let doubt = record_attempt(
                    storage,
                    cancellation,
                    &intent,
                    attempt.clone(),
                    source_work,
                    without_answer(issue.clone()),
                )
                .await?;
                if refused.is_some() || issue == DiagnosticAnalysisIssue::EvidenceUnavailable {
                    return Ok(WorkResult { doubt, ..withheld(job, &issue)? });
                }
                let failure = failed(job, error, attempt.map(|attempt| attempt.capture), source_work)?;
                return Ok(WorkResult { cost: admitted.cost(), doubt, ..failure });
            }
        };
        let (manifest, attempt) = (&capture.manifest, admitted.attempt()?);
        let Answer { attempt, result, found, is_damaged } =
            match read_answer(storage.outbox, manifest, attempt.as_ref(), &request, &intent).await? {
                Ok(answer) => answer,
                Err(broken) => {
                    let lost = distrust(storage, cancellation, job, &intent, attempt, broken).await?;
                    return Ok(WorkResult { cost: admitted.cost(), ..lost });
                }
            };
        let mut completed = work::completed_for(job.into(), capture, admitted.source_work(), None, Outcome::Complete)?;
        completed.outcome = match result {
            Some(result) => {
                if !matches!(intent.focus, DiagnosticFocus::SourceRead { .. }) && !is_damaged {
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
                completed.doubt = record_attempt(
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
        if let Some(issue) = held_back(storage.outbox, intent, job)? {
            return Ok(Revalidation::Withheld(issue));
        }
        // Incidents of the same moment are queued together, so the first one's refusal answers the others too.
        if let Some(issue) = self.bindings.refusal(job) {
            return Ok(Revalidation::Withheld(issue.clone()));
        }
        let Some(catalog) = planning::metadata(backend.telemetry_recipes(&target.connection))? else {
            return Ok(Revalidation::Withheld(DiagnosticAnalysisIssue::Unsupported));
        };
        if let Err(broken) = planning::check_catalog(&catalog) {
            return Ok(Revalidation::Withheld(lose_try(storage.outbox, intent, job, &broken).await?));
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
            return Ok(Revalidation::Withheld(lose_try(storage.outbox, intent, job, &broken).await?));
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
                return Ok(Revalidation::Withheld(lose_try(storage.outbox, intent, job, &broken).await?));
            }
        }
        if let Err(broken) = storage.outbox.pin_investigation_parent(intent).await? {
            return Ok(Revalidation::Withheld(lose_try(storage.outbox, intent, job, &broken).await?));
        }
        let asked_about = &intent.focus.parent().capture.observation_id;
        let current = match storage.outbox.diagnostic_input(asked_about, DIAGNOSTIC_CONTROLLER_VERSION).await {
            Err(error) if is_missing(&error) => return Ok(missing_evidence(cancellation)),
            current => current?,
        };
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

/// What came back for a question, once it is known to be its own.
struct Answer {
    attempt: DiagnosticAttemptReceipt,
    /// Only of a complete read.
    result: Option<DiagnosticCaptureRef>,
    found: Option<u32>,
    /// No incident can take it as its answer any more.
    is_damaged: bool,
}

/// The inner error is a mistake of the provider: what it returned belongs to another request, attempt or question.
async fn read_answer(
    outbox: &mut Outbox,
    manifest: &CollectionManifest,
    attempt: Option<&DiagnosticAttemptReceipt>,
    request: &CollectionRequest,
    intent: &DiagnosticInvestigationIntent,
) -> Result<Result<Answer>> {
    let answer = match belongs(manifest, attempt, request, intent) {
        Ok(answer) => answer,
        broken => return Ok(broken),
    };
    if answer.result.is_none()
        || matches!(intent.focus, DiagnosticFocus::SourceRead { .. } | DiagnosticFocus::RecordedExecution { .. })
    {
        return Ok(Ok(answer));
    }
    let input = match outbox.diagnostic_input(&manifest.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).await {
        // Its diagnosis is lost next, and whoever settles the question counts the try.
        Err(error) if is_missing(&error) => return Ok(Ok(Answer { is_damaged: true, ..answer })),
        input => input?,
    };
    if answer.result.as_ref() != Some(&input.parent) || manifest.description.as_ref() != Some(&input.source) {
        return Ok(Err(other_question()));
    }
    let found = intent.focus.found(&input.source, input.rows.iter().map(|row| &row.row.record));
    Ok(found.map(|found| Answer { found, ..answer }))
}

fn belongs(
    manifest: &CollectionManifest,
    attempt: Option<&DiagnosticAttemptReceipt>,
    request: &CollectionRequest,
    intent: &DiagnosticInvestigationIntent,
) -> Result<Answer> {
    let broken = || CollectionStop::InvalidPage.error();
    if manifest.request != *request
        || manifest.description.as_ref().is_some_and(|source| source.matches_request(request).is_err())
    {
        return Err(locate_error!(broken(), "investigation.answer.other_request"));
    }
    let attempt = attempt
        .filter(|attempt| attempt.capture == manifest.capture)
        .ok_or_else(|| locate_error!(broken(), "investigation.answer.other_attempt"))?
        .clone();
    let lineage = manifest.investigation.as_ref();
    if !lineage.is_some_and(|lineage| lineage.is_of(intent)) {
        return Err(other_question());
    }
    if manifest.status != CollectionStatus::Complete {
        return Ok(Answer { attempt, result: None, found: None, is_damaged: false });
    }
    let (Some(source), Some(manifest_sha256)) = (&manifest.description, attempt.manifest_sha256.clone()) else {
        return Err(other_question());
    };
    if !matches!(super::queue::result_matches_intent(source, lineage, intent), Ok(true)) {
        return Err(other_question());
    }
    let source_scope_id = source.captured_range().map_err(|_| other_question())?.scope_id;
    let result = DiagnosticCaptureRef { capture: manifest.capture.clone(), manifest_sha256, source_scope_id };
    Ok(Answer { attempt, result: Some(result), found: None, is_damaged: false })
}

fn other_question() -> culprit_model::Error {
    locate_error!(CollectionStop::InvalidPage.error(), "investigation.answer.other_question")
}

/// Nothing else that a provider says about a read counts once it has returned something that belongs elsewhere. This try
/// has no answer, and its server waits until the record of the read shows that it has ended.
async fn distrust(
    storage: &mut CaptureStorage<'_, NativeRange>,
    cancellation: &CancellationToken,
    job: &FocusedJob,
    intent: &DiagnosticInvestigationIntent,
    attempt: Option<DiagnosticAttemptReceipt>,
    broken: culprit_model::Error,
) -> Result<WorkResult> {
    let issue = lose_try(storage.outbox, intent, job, &broken).await?;
    let capture = match attempt.map(|attempt| attempt.capture) {
        Some(capture) => {
            let is_ours = storage.outbox.distrust_attempt(&job.connection, &capture, code_rule(&broken)).await?;
            is_ours.then_some(capture)
        }
        None => None,
    };
    record_attempt(storage, cancellation, intent, None, SourceWorkState::Unconfirmed, without_answer(issue)).await?;
    // The hold is in the journal. The question itself has nothing left to wait for.
    let failure = failed(job, broken, capture, SourceWorkState::Quiescent)?;
    Ok(WorkResult { doubt: Some(Doubt::OtherAnswer), ..failure })
}

/// A question that never reached its capture gives its turn back when the queue is full. The receipt of a
/// capture has to be kept, so it waits for the archive beside this fleet to make room.
///
/// Only what is written down is released. If the incident can't take the receipt of a read that failed, the read counts
/// as unconfirmed work of its source until the source's own record shows that it has ended. Many places end with this, so it
/// comes in a box.
fn record_attempt(
    storage: &mut CaptureStorage<'_, NativeRange>,
    cancellation: &CancellationToken,
    intent: &DiagnosticInvestigationIntent,
    attempt: Option<DiagnosticAttemptReceipt>,
    source_work: SourceWorkState,
    outcome: DiagnosticInvestigationOutcome,
) -> Pin<Box<impl Future<Output = Result<Option<Doubt>>>>> {
    Box::pin(async move {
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
                    let Some(capture) = &captured else { return Ok(None) };
                    if recorded {
                        storage.outbox.release_attempt(capture).await?;
                        return Ok(None);
                    }
                    return Ok(storage.outbox.doubt_attempt(capture).await?.then_some(Doubt::NoReceipt));
                }
            }
        }
    })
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
    withheld_issue(error.diagnostic())
        .unwrap_or_else(|| stopped_issue(CollectionStop::from_error(error), Some(error.code)))
}

/// Why an unfinished read has no answer.
pub(super) fn event_issue(event: &FleetCollectionEvent) -> Option<DiagnosticAnalysisIssue> {
    let CollectionStatus::Incomplete(stopped) = event.status else { return None };
    Some(withheld_issue(event.diagnostic.as_ref()).unwrap_or_else(|| stopped_issue(stopped, event.error_code)))
}

/// `None` if neither the server nor the check of its load kept the answer back.
fn withheld_issue(diagnostic: Option<&culprit_model::error::ErrorDiagnostic>) -> Option<DiagnosticAnalysisIssue> {
    let diagnostic = diagnostic?;
    let refused = diagnostic.refusal.clone().map(|refusal| DiagnosticAnalysisIssue::Refused { refusal });
    refused.or_else(|| diagnostic.pressure.clone().map(|load| DiagnosticAnalysisIssue::PutOff { load }))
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
        Outcome::Unanswered | Outcome::OutOfTime => FocusRetry::Unanswered,
        Outcome::NoConnection => FocusRetry::NoConnection,
        Outcome::DatabaseUnavailable => FocusRetry::DatabaseUnavailable,
        Outcome::Failed => FocusRetry::Failed,
        _ => return Err(locate_error!(CollectionStop::InvalidPage.error())),
    };
    // The attempt is over here, so a read that nobody settled may still run.
    let source_work = if source_work == SourceWorkState::Active { SourceWorkState::Unconfirmed } else { source_work };
    Ok(Outcome::FocusedRetry { reason, attempt, source_work })
}
