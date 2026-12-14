//! Revalidate one admitted question before delegating to the shared native capture lifecycle.

use super::evidence::resolve_optional_evidence;
use super::*;
use crate::collector::diagnostics::record_investigation;
use crate::collector::fleet::FleetBackend;
use crate::collector::fleet::FleetJournal;
use crate::collector::fleet::admission::AdmittedBackend;
use crate::collector::fleet::scheduler::FocusRetry;
use crate::collector::fleet::scheduler::FocusedJob;
use crate::collector::fleet::scheduler::Outcome;
use crate::collector::fleet::storage::CaptureStorage;
use crate::collector::fleet::work;
use culprit_model::locate_error;
use culprit_model::{
    CaptureIdentity,
    error_detail::{CollectionStop, DeliveryProblem, OutboxProblem},
};
use culprit_protocol::recipes::recipe_catalog_is_valid;
use culprit_protocol::{
    CollectionStatus, DiagnosticAnalysisStatus, DiagnosticCaptureRef, FleetWork, SourceWorkState,
    collector_fleet::{DiagnosticAnalysisIssue, DiagnosticAttemptReceipt},
};
use culprit_read::cancellation::CollectionCancellation;

struct ReadyInvestigation {
    intent: DiagnosticInvestigationIntent,
    route_revision: String,
}

enum Revalidation {
    Ready(Box<ReadyInvestigation>),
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
        cancellation: &CollectionCancellation,
    ) -> Result<WorkResult> {
        let intent =
            journal.focused_intent(&job.key).await?.ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        if !crate::collector::fleet::scheduler::matches_intent(job, &intent) {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        let ready = match self.revalidate(backend, storage, job, &intent, cancellation).await? {
            Revalidation::Ready(ready) => ready,
            Revalidation::Withheld(issue) => {
                match resolve_optional_evidence(
                    storage.outbox,
                    &job.connection,
                    intent.focus.parent(),
                    storage.recovery,
                    cancellation,
                )
                .await
                {
                    Ok(Some(_)) => {
                        record_attempt(
                            storage.outbox,
                            &intent,
                            None,
                            SourceWorkState::NotStarted,
                            DiagnosticInvestigationOutcome::Stopped { issue: issue.clone() },
                        )
                        .await?
                    }
                    Ok(None) if cancellation.is_cancelled() => {
                        return failed(
                            job,
                            locate_error!(CollectionStop::Cancelled.error()),
                            None,
                            SourceWorkState::NotStarted,
                        );
                    }
                    Ok(None) => {}
                    Err(error) => return Err(error),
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
            storage.outbox,
            &intent,
            None,
            SourceWorkState::NotStarted,
            DiagnosticInvestigationOutcome::Admitted,
        )
        .await?;
        let request = CollectionRequest {
            subject: job.subject.clone(),
            selection: ready.intent.selection()?,
            budget: ready.intent.qualification.budget().clone(),
        };
        let capture = match admitted
            .capture_routed(
                &job.connection,
                request.clone(),
                storage.outbox,
                cancellation,
                &ready.route_revision,
                &ready.intent,
            )
            .await
        {
            Ok(capture) => capture,
            Err(error) => {
                let source_work = admitted.source_work();
                let attempt = admitted.attempt()?;
                let issue = stopped_issue(
                    CollectionStop::from_error(&error),
                    Some(error.code),
                    error.detail == Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::Capacity)),
                );
                // Persist the owner receipt before failure classification can stop the fleet for uncertain closure.
                record_attempt(
                    storage.outbox,
                    &intent,
                    attempt.clone(),
                    source_work,
                    DiagnosticInvestigationOutcome::Stopped { issue },
                )
                .await?;
                return failed(job, error, attempt.map(|attempt| attempt.capture), source_work);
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
        let result = if manifest.status == CollectionStatus::Complete
            && matches!(
                ready.intent.focus,
                DiagnosticFocus::SourceRead { .. } | DiagnosticFocus::RecordedExecution { .. }
            ) {
            let source =
                manifest.description.as_ref().ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
            if !super::queue::result_matches_intent(source, manifest.investigation.as_ref(), &ready.intent)? {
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
                || !super::queue::result_matches_intent(&input.source, manifest.investigation.as_ref(), &ready.intent)?
            {
                return Err(locate_error!(DeliveryProblem::Integrity.error()));
            }
            Some(input.parent)
        } else {
            None
        };
        let mut completed = work::completed_for(job.into(), capture, None, false)?;
        completed.outcome = match result {
            Some(result) => {
                if !matches!(intent.focus, DiagnosticFocus::SourceRead { .. }) {
                    record_attempt(
                        storage.outbox,
                        &intent,
                        Some(attempt),
                        admitted.source_work(),
                        DiagnosticInvestigationOutcome::Captured { capture: result.clone() },
                    )
                    .await?;
                }
                Outcome::FocusedComplete { result }
            }
            None => {
                let CollectionStatus::Incomplete(stopped) = completed.event.status else {
                    return Err(locate_error!(CollectionStop::InvalidPage.error()));
                };
                let issue = stopped_issue(stopped, completed.event.error_code, completed.pause_all);
                record_attempt(
                    storage.outbox,
                    &intent,
                    Some(attempt.clone()),
                    admitted.source_work(),
                    DiagnosticInvestigationOutcome::Stopped { issue },
                )
                .await?;
                retry(completed.outcome, Some(attempt.capture), admitted.source_work())?
            }
        };
        Ok(completed)
    }

    async fn revalidate(
        &self,
        backend: &dyn FleetBackend<BuiltinCaptureFiles>,
        storage: &mut CaptureStorage<'_, NativeRange>,
        job: &FocusedJob,
        intent: &DiagnosticInvestigationIntent,
        cancellation: &CollectionCancellation,
    ) -> Result<Revalidation> {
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
        let Some(catalog) = planning::metadata(backend.telemetry_recipes(&target.connection))? else {
            return Ok(Revalidation::Withheld(DiagnosticAnalysisIssue::Unsupported));
        };
        if !recipe_catalog_is_valid(&catalog) {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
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
        let Some((source, original)) = resolve_optional_evidence(
            storage.outbox,
            &job.connection,
            intent.focus.parent(),
            storage.recovery,
            cancellation,
        )
        .await?
        else {
            return Ok(missing_evidence(cancellation));
        };
        if !intent.matches_parent_record(&source, &original) {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        if let DiagnosticExecutionBinding::Shared { owner } = &intent.execution {
            let Some((owner_source, owner_row)) =
                resolve_optional_evidence(storage.outbox, &job.connection, owner, storage.recovery, cancellation)
                    .await?
            else {
                return Ok(missing_evidence(cancellation));
            };
            if !intent.matches_shared_owner(&owner_source, &owner_row) {
                return Err(locate_error!(DeliveryProblem::Integrity.error()));
            }
        }
        storage.outbox.pin_investigation_parent(intent).await?;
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
        if !binding.observed_after(&episode.last_seen_at) {
            return Ok(Revalidation::Withheld(DiagnosticAnalysisIssue::SourceChanged));
        }
        let caller_budget = binding.budget(backend, target)?;
        if caller_budget.as_ref().is_none_or(|budget| !intent.matches_admission(episode, recipe, &component, budget)) {
            return Ok(Revalidation::Withheld(DiagnosticAnalysisIssue::PolicyChanged));
        }
        let authority = super::evidence::verify_execution_admission(
            backend,
            storage.outbox,
            &job.connection,
            &intent.qualification,
            storage.recovery,
            cancellation,
        )
        .await?;
        match authority {
            super::evidence::ExecutionAdmissionStatus::Verified => {}
            super::evidence::ExecutionAdmissionStatus::EvidenceUnavailable => {
                return Ok(missing_evidence(cancellation));
            }
            super::evidence::ExecutionAdmissionStatus::Refused(issue) => return Ok(Revalidation::Withheld(issue)),
        }
        Ok(Revalidation::Ready(Box::new(ReadyInvestigation {
            intent: intent.clone(),
            route_revision: binding.revision.clone(),
        })))
    }
}

fn missing_evidence(cancellation: &CollectionCancellation) -> Revalidation {
    if cancellation.is_cancelled() {
        Revalidation::Cancelled
    } else {
        Revalidation::Withheld(DiagnosticAnalysisIssue::EvidenceUnavailable)
    }
}

async fn record_attempt(
    outbox: &mut crate::collector::outbox::Outbox,
    intent: &DiagnosticInvestigationIntent,
    attempt: Option<DiagnosticAttemptReceipt>,
    source_work: SourceWorkState,
    outcome: DiagnosticInvestigationOutcome,
) -> Result<()> {
    let outcome = match outcome {
        DiagnosticInvestigationOutcome::Stopped {
            issue: DiagnosticAnalysisIssue::SourceUnavailable { stopped: Some(CollectionStop::RetentionGap), .. },
        } if matches!(intent.focus, DiagnosticFocus::RecordedExecution { .. }) => {
            DiagnosticInvestigationOutcome::Stopped { issue: DiagnosticAnalysisIssue::NativeContextGone }
        }
        outcome => outcome,
    };
    let (status, issue) = match &outcome {
        DiagnosticInvestigationOutcome::Stopped { issue: DiagnosticAnalysisIssue::NativeContextGone }
            if matches!(intent.focus, DiagnosticFocus::RecordedExecution { .. }) =>
        {
            (DiagnosticAnalysisStatus::Unresolved, Some(DiagnosticAnalysisIssue::NativeContextGone))
        }
        DiagnosticInvestigationOutcome::Stopped { issue } => (DiagnosticAnalysisStatus::Deferred, Some(issue.clone())),
        DiagnosticInvestigationOutcome::Captured { .. }
            if matches!(intent.focus, DiagnosticFocus::RecordedExecution { .. }) =>
        {
            (DiagnosticAnalysisStatus::Analyzed, None)
        }
        _ => (DiagnosticAnalysisStatus::Collecting, None),
    };
    let event = DiagnosticInvestigationEvent { intent: Box::new(intent.clone()), attempt, source_work, outcome };
    record_investigation(outbox, event, status, issue).await
}

fn stopped_issue(
    stopped: CollectionStop,
    code: Option<culprit_model::ErrorCode>,
    capacity: bool,
) -> DiagnosticAnalysisIssue {
    if capacity {
        return DiagnosticAnalysisIssue::Capacity;
    }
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
    failed(job, stopped.error(), None, SourceWorkState::NotStarted)
}

fn failed(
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
        Outcome::More => FocusRetry::More,
        Outcome::Pressure => FocusRetry::Pressure,
        Outcome::Failed => FocusRetry::Failed,
        _ => return Err(locate_error!(CollectionStop::InvalidPage.error())),
    };
    Ok(Outcome::FocusedRetry { reason, attempt, source_work })
}
